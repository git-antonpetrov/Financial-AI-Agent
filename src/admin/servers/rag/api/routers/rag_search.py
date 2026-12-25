"""Ищет выдержки в актуальных утверждённых документах общего корпуса."""

import base64
import hmac
import os
import re
import time
from contextlib import closing
from datetime import UTC, date, datetime, timedelta, timezone
from typing import Annotated, Literal

from cryptography import x509
import psycopg2
from cryptography.hazmat.primitives import hashes
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from src.common.security.crl import parse_serial_number
from src.common.wire.rag import (
    REPORT_PATH, REQUEST_PATH, SOURCE_PATTERN, SOURCE_PREFIX, SUBGRAPHS, TOPICS, request_payload, response_receipt,
)

from pathlib import Path as FilePath

from src.admin.servers.shared.db import database
from src.admin.servers.shared.db.database import get_db
from src.admin.servers.shared.db.models import AgentRequest, Document
from src.admin.servers.shared.db.rag_schemas import REPORT_KEY, REPORT_TTL, Core, RuntimeReport, Subgraph, Totals
from redis.exceptions import RedisError
from src.admin.servers.shared.security.encryption import resolve_encryption_key
from src.admin.servers.shared.security.mtls import verify_rag_client_certificate
from src.admin.servers.shared.security.signatures import (
    ReplayStoreUnavailable,
    record_admin_nonce_if_new,
    sign_server_receipt,
    verify_digital_signature,
)
from src.admin.servers.shared.security.x509 import validate_x509_certificate_chain


SEARCH_PATH = "/api/v1/rag/search"
SOURCE_PATH = SOURCE_PREFIX + "{document_id}/{version}"
_MOSCOW = timezone(timedelta(hours=3))
_CORPUS = "main"
_MAX_HITS = 5
_MAX_SNIPPET = 8192
_MAX_REQUEST_SIZE = 64 * 1024
_MAX_CERTIFICATE_HEADER = 16 * 1024
_CLOCK_SKEW_SECONDS = 60
_NO_STORE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
_UNAVAILABLE = "Актуальное состояние базы знаний недоступно"

router = APIRouter(tags=["RAG Search"])


def _resolve_receipt_signing_key() -> str:
    """Загружает выделенный ключ квитанций RAG без доступа к ключам администратора."""
    path = FilePath(os.getenv("RAG_API_KEY_PATH", "/certs/rag_api.key"))
    try:
        key = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        key = ""
    if not key:
        raise HTTPException(status_code=503, detail="Подпись ответа недоступна", headers=_NO_STORE)
    return key


class SearchRequest(BaseModel):
    """Принимает поисковый текст без возможности выбрать корпус."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    query: Annotated[str, StringConstraints(min_length=1, max_length=8192, strict=True)]
    category: Annotated[str, StringConstraints(pattern=r"^[a-z_]{1,32}$", strict=True)] | None = None
    as_of: Annotated[date, Field(strict=True)] | None = None


class RelatedRequest(BaseModel):
    """Ограничивает обход связей ранее выданным форматом ссылки."""

    model_config = ConfigDict(extra="forbid")
    operation: Literal["rag_history", "rag_relations"]
    source: str = Field(strict=True, max_length=256)


class SearchHit(BaseModel):
    """Передаёт выдержку и проверяемую ссылку на редакцию документа."""

    document_id: str
    title: str
    version: str
    snippet: str
    source_url: str
    path: str | None = None
    locator: str | None = None
    page: int | None = None
    revision_date: str | None = None


class SearchResponse(BaseModel):
    """Ограничивает выдачу пятью выдержками."""

    status: str = "ok"
    unavailable: tuple[str, ...] = ()
    hits: list[SearchHit] = Field(max_length=_MAX_HITS)


def is_rag_read(method: str, path: str) -> bool:
    """Определяет точные методы и пути выделенного клиента поиска."""
    return (method == "POST" and path in (SEARCH_PATH, REPORT_PATH, REQUEST_PATH)) or (
        method == "GET" and SOURCE_PATTERN.fullmatch(path) is not None
    )


def _signed_request(request: Request, body: bytes) -> tuple[str, bytes]:
    """Проверяет сертификат, привязку подписи к запросу и одноразовость nonce."""
    cert_info = verify_rag_client_certificate(request, redis_conn=request.app.state.redis)
    timestamp = request.headers.get("x-timestamp", "")
    nonce = request.headers.get("x-nonce", "")
    signature = request.headers.get("x-signature", "")
    if (
        request.scope.get("query_string")
        or re.fullmatch(r"[0-9]{10}", timestamp) is None
        or abs(int(time.time()) - int(timestamp)) > _CLOCK_SKEW_SECONDS
        or re.fullmatch(r"[a-zA-Z0-9_-]{43}", nonce) is None
        or re.fullmatch(r"[a-zA-Z0-9+/=]{1,2048}", signature) is None
    ):
        raise HTTPException(status_code=401, detail="Подписанный запрос недействителен", headers=_NO_STORE)

    try:
        forwarded = request.headers.getlist("x-client-cert-der")
        if len(forwarded) != 1 or not 0 < len(forwarded[0]) <= _MAX_CERTIFICATE_HEADER:
            raise ValueError("Ожидается один заголовок с сертификатом")
        der = base64.b64decode(forwarded[0], validate=True)
        certificate = x509.load_der_x509_certificate(der)
    except ValueError:
        raise HTTPException(
            status_code=403, detail="Сертификат клиента поиска недействителен", headers=_NO_STORE
        ) from None

    fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
    if not hmac.compare_digest(fingerprint, cert_info["fingerprint"].lower()) or (
        certificate.serial_number not in parse_serial_number(cert_info["serial"])
    ):
        raise HTTPException(status_code=403, detail="Сертификат клиента поиска недействителен", headers=_NO_STORE)
    validate_x509_certificate_chain(certificate, redis_conn=request.app.state.redis)
    canonical = request_payload(request.method, request.url.path, timestamp, nonce, body)
    if not verify_digital_signature(certificate, signature, canonical):
        raise HTTPException(status_code=403, detail="Подпись запроса недействительна", headers=_NO_STORE)
    try:
        accepted = record_admin_nonce_if_new(
            f"rag:{fingerprint}:{nonce}", 2 * _CLOCK_SKEW_SECONDS + 1,
            redis_conn=request.app.state.redis, require_redis=True,
        )
    except ReplayStoreUnavailable:
        raise HTTPException(
            status_code=503, detail="Проверка одноразовости запроса недоступна", headers=_NO_STORE
        ) from None
    if not accepted:
        raise HTTPException(status_code=409, detail="Повтор подписанного запроса", headers=_NO_STORE)
    request.state.rag_principal = fingerprint
    return nonce, canonical


async def _verified_request(request: Request, body: bytes) -> tuple[str, bytes]:
    """Выносит проверку сертификата и подписи из основного цикла."""
    return await run_in_threadpool(_signed_request, request, body)


async def _request_body(request: Request, limit: int) -> bytes:
    """Читает ограниченное точное тело, которое проверяет цифровая подпись."""
    body = bytearray()
    async for block in request.stream():
        if len(body) + len(block) > limit:
            raise HTTPException(status_code=413, detail="Тело запроса превышает допустимый размер", headers=_NO_STORE)
        body.extend(block)
    return bytes(body)


def _sign_response(response: Response, nonce: str, canonical: bytes) -> Response:
    """Подписывает код и точные байты ответа квитанцией, привязанной к запросу."""
    signature, _ = sign_server_receipt(
        response_receipt(nonce, canonical, response.status_code, response.body),
        private_key_pem=_resolve_receipt_signing_key(),
    )
    if not signature:
        raise HTTPException(status_code=503, detail="Подпись ответа недоступна", headers=_NO_STORE)
    response.headers.update(_NO_STORE)
    response.headers["X-Server-Signature"] = signature
    return response


def _lookup(
    day: date,
    query: str | None,
    revision: str | None,
    generation: str | None,
    position: int | None,
    category: str | None,
    principal: str,
    offset: int,
    operation: str | None,
):
    """Читает реестр отдельным сеансом с проверкой имени сервера PostgreSQL."""
    from src.admin.servers.rag.engine import hybrid
    from src.admin.servers.shared.legal import validity as legal

    with closing(
        psycopg2.connect(
            host=database.DB_HOST,
            dbname=database.POSTGRES_DB,
            user=database.POSTGRES_USER,
            password=database.POSTGRES_PASSWORD,
            sslmode="verify-full",
            sslrootcert=os.getenv("SSL_CERT_FILE", "/certs/ca.crt"),
            connect_timeout=5,
            options="-c statement_timeout=10000",
        )
    ) as conn:
        conn.set_session(readonly=True, isolation_level="REPEATABLE READ")
        if query is not None:
            return hybrid.search(conn, resolve_encryption_key(), query, day, category, principal)
        if revision is None or generation is None or position is None:
            raise ValueError("Не указаны координаты источника.")
        if operation:
            return legal.related(conn, resolve_encryption_key(), revision, generation, day, position, operation)
        return legal.read(conn, resolve_encryption_key(), revision, generation, day, position, offset=offset)


async def _registry(
    db: AsyncSession,
    day: date,
    *,
    query=None,
    revision=None,
    generation=None,
    position=None,
    category=None,
    principal="",
    offset=0,
    operation=None,
):
    """Выполняет чтение реестра документов в пуле потоков без подмены при отказе."""
    _ = db
    try:
        return await run_in_threadpool(
            _lookup, day, query, revision, generation, position, category, principal, offset, operation
        )
    except Exception:
        raise HTTPException(503, _UNAVAILABLE, headers=_NO_STORE) from None


def _parse_version(version: str) -> tuple[str, int, int | None, date]:
    """Разбирает 3- или 4-компонентную версию ссылки формата gen.pos[.offset].when."""
    parts = version.split(".")
    if len(parts) not in (3, 4):
        raise ValueError("Некорректный формат версии")
    generation, position_raw, *offset_parts, when = parts
    position = int(position_raw)
    offset = int(offset_parts[0]) if offset_parts else None
    day = datetime.now(_MOSCOW).date() if when == "current" else date.fromisoformat(when)
    return generation, position, offset, day


@router.post(SEARCH_PATH, response_model=SearchResponse)
async def search_rag_document(request: Request, db: Annotated[AsyncSession, Depends(get_db)]) -> Response:
    """Возвращает наиболее релевантные выдержки из актуальных документов корпуса."""
    body = await _request_body(request, _MAX_REQUEST_SIZE)
    nonce, canonical = await _verified_request(request, body)
    try:
        params = SearchRequest.model_validate_json(body)
    except ValidationError:
        try:
            related = RelatedRequest.model_validate_json(body)
            if not SOURCE_PATTERN.fullmatch(related.source):
                raise ValueError
            revision, version = related.source.rsplit("/", 2)[1:]
            generation, position, _, day = _parse_version(version)
        except ValueError:
            raise HTTPException(422, "Некорректные параметры поиска", headers=_NO_STORE) from None
        found = await _registry(
            db, day, revision=revision, generation=generation, position=position, operation=related.operation
        )
        if found is None:
            raise HTTPException(503, _UNAVAILABLE, headers=_NO_STORE)
        items = found
    else:
        query = params.query
        day = params.as_of or datetime.now(_MOSCOW).date()
        found = await _registry(db, day, query=query, category=params.category, principal=request.state.rag_principal)
        if found is None:
            raise HTTPException(503, _UNAVAILABLE, headers=_NO_STORE)
        items = [(item, params.as_of or "current") for item in (getattr(found, "hits", found) or [])[:_MAX_HITS]]
    hits = []
    unavailable = getattr(found, "unavailable", ())
    for item, effective in items:
        version = f"{item.generation_id}.{item.position}.{effective}"
        hits.append(
            SearchHit(
                document_id=item.revision_id,
                title=item.alias[:160],
                version=version,
                snippet=item.text[:_MAX_SNIPPET],
                path=getattr(item, "path", None),
                locator=getattr(item, "locator", None),
                page=getattr(item, "page", None),
                revision_date=str(item.revision_date) if getattr(item, "revision_date", None) else None,
                source_url=SOURCE_PATH.format(document_id=item.revision_id, version=version),
            )
        )
    status = "partial" if unavailable else ("ok" if hits else "empty")
    result = SearchResponse(hits=hits, status=status, unavailable=unavailable)
    while True:
        response = JSONResponse(result.model_dump(exclude_none=True))
        if len(response.body) <= 64 * 1024:
            return _sign_response(response, nonce, canonical)
        if len(result.hits) > 1:
            result.hits.pop()
        else:
            raise HTTPException(503, _UNAVAILABLE, headers=_NO_STORE)


@router.get(SOURCE_PATH, response_class=PlainTextResponse)
async def read_rag_source(
    request: Request,
    document_id: Annotated[str, Path(max_length=36)],
    version: Annotated[str, Path(max_length=80)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    """Возвращает точную редакцию источника после повторной проверки её актуальности."""
    body = await _request_body(request, 0)
    nonce, canonical = await _verified_request(request, body)
    if not SOURCE_PATTERN.fullmatch(request.url.path):
        raise HTTPException(422, "Некорректная ссылка", headers=_NO_STORE)
    try:
        generation, position, offset, day = _parse_version(version)
    except ValueError:
        raise HTTPException(422, "Некорректная дата", headers=_NO_STORE) from None
    source = await _registry(
        db,
        day,
        revision=document_id,
        generation=generation,
        position=position,
        **({"offset": offset} if offset is not None else {}),
    )
    if not source:
        raise HTTPException(404, "Источник недоступен", headers=_NO_STORE)
    return _sign_response(PlainTextResponse(source), nonce, canonical)


__all__ = ["Core", "RuntimeReport", "Subgraph", "Totals", "is_rag_read", "router"]


@router.post(REPORT_PATH)
async def runtime_report(request: Request, db: Annotated[AsyncSession, Depends(get_db)]) -> Response:
    """Подтверждает доступ к таблице документов без извлечения текстов."""
    body = await _request_body(request, 4096)
    nonce, canonical = await _verified_request(request, body)
    now = datetime.now(UTC)
    try:
        report = RuntimeReport.model_validate_json(body)
        names = [item.name for item in report.subgraphs]
        if len(names) != len(set(names)) or not set(names).issubset(SUBGRAPHS):
            raise ValueError
        if report.started_at.tzinfo is None or report.started_at > now:
            raise ValueError
        for item in [report, *report.subgraphs]:
            if item.errors > item.processed or bool(item.processed) != (item.average_ms is not None):
                raise ValueError
    except ValueError:
        raise HTTPException(status_code=422, detail="Некорректный отчёт", headers=_NO_STORE) from None
    await db.execute(select(Document.id).where(Document.agent_name == _CORPUS).limit(1))
    response = _sign_response(JSONResponse({"ok": True}), nonce, canonical)
    core = Core(checked_at=now, **report.model_dump())
    redis_client = getattr(request.app.state, "redis", None)
    if redis_client is None:
        raise HTTPException(status_code=503, detail="Запись отчёта недоступна", headers=_NO_STORE)
    try:
        saved = await run_in_threadpool(redis_client.setex, REPORT_KEY, REPORT_TTL, core.model_dump_json())
    except (OSError, RedisError):
        saved = False
    if not saved:
        raise HTTPException(status_code=503, detail="Запись отчёта недоступна", headers=_NO_STORE)
    return response


class TopicRequest(BaseModel):
    """Не допускает передачи произвольного обоснования из диалога."""

    model_config = ConfigDict(strict=True, extra="forbid")
    topic: str


@router.post(REQUEST_PATH)
async def suggest_document(request: Request, db: Annotated[AsyncSession, Depends(get_db)]) -> Response:
    """Сериализует конкурирующие заявки по теме и сохраняет одну ожидающую запись."""
    body = await _request_body(request, 256)
    nonce, canonical = await _verified_request(request, body)
    try:
        topic = TopicRequest.model_validate_json(body).topic
        if topic not in TOPICS:
            raise ValueError
    except ValueError:
        raise HTTPException(status_code=422, detail="Недопустимая тема", headers=_NO_STORE) from None
    async with db.begin():
        if db.get_bind().dialect.name == "postgresql":
            await db.execute(select(func.pg_advisory_xact_lock(func.hashtext("rag-topic:" + topic))))
        pending = await db.execute(
            select(AgentRequest.id)
            .where(
                AgentRequest.agent_name == _CORPUS,
                AgentRequest.document_name_ru == topic,
                AgentRequest.status == "pending",
            )
            .limit(1)
        )
        if pending.first() is None:
            db.add(
                AgentRequest(
                    agent_name=_CORPUS,
                    document_name_ru=topic,
                    document_name_en=topic.replace("ФЗ", "FZ"),
                    justification_ru="Ядро не нашло выдержок по запросу с упоминанием закона.",
                    justification_en="The core found no excerpts for a query mentioning this law.",
                    status="pending",
                )
            )
    return _sign_response(JSONResponse({"ok": True}), nonce, canonical)
