"""Ищет выдержки в актуальных утверждённых документах общего корпуса."""

import base64
import hashlib
import hmac
import json
import os
import re
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, timezone
from typing import Annotated, Literal

from cryptography import x509
import psycopg2
from cryptography.hazmat.primitives import hashes
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError
from sqlalchemy import Integer, Text, and_, case, cast, func, select, type_coerce
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.functions import FunctionElement
from starlette.concurrency import run_in_threadpool

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from src.common.security.crl import parse_serial_number
from src.common.wire.rag import REPORT_PATH, REQUEST_PATH, SUBGRAPHS, TOPICS, request_payload, response_receipt

from pathlib import Path as FilePath

from src.admin.servers.shared.db import database
from src.admin.servers.shared.db.database import get_db
from src.admin.servers.shared.db.models import MAX_RAG_EVENT_CHARS, AgentRequest, AuditLog, Document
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
SOURCE_PATH = "/api/v1/rag/sources/{document_id}/{version}"
_SOURCE_REQUEST = re.compile(r"/api/v1/rag/sources/[1-9][0-9]{0,9}/[0-9a-f]{64}")
_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
_REGISTRY_SOURCE = re.compile(
    rf"/api/v1/rag/sources/{_UUID}/{_UUID}\.(?:[0-9]{{1,12}}\.(?:[1-9][0-9]{{0,8}}\.)?)?(?:current|[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}})"
)
_MOSCOW = timezone(timedelta(hours=3))
_VERSION = re.compile(r"[0-9a-f]{64}")
_WORD = re.compile(r"[^\W_]{3,}")
_CORPUS = "main"
_MAX_DOCUMENTS = 200
_MAX_DOCUMENT_SIZE = 1024 * 1024
_MAX_CORPUS_SIZE = 8 * 1024 * 1024
# В БД Document.raw_content хранится в EncryptedText ("ENC1:"/"ENC2:" + base64url(nonce + ct + tag)).
# Допуск шифротекста учитывает расширение Base64 (~4/3) и служебный заголовок без пропуска > 1 MiB.
_MAX_STORED_DOCUMENT_SIZE = ((_MAX_DOCUMENT_SIZE + 64 + 2) // 3) * 4
_MAX_STORED_CORPUS_SIZE = ((_MAX_CORPUS_SIZE + (_MAX_DOCUMENTS * 64) + 2) // 3) * 4
_MAX_DELETE_EVENTS = 1000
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


@dataclass(frozen=True, slots=True)
class _ApprovedDocument:
    """Хранит принятую редакцию в пределах одного вызова."""

    id: int
    title: str
    version: str
    body: str


def is_rag_read(method: str, path: str) -> bool:
    """Определяет точные методы и пути выделенного клиента поиска."""
    return (method == "POST" and path in (SEARCH_PATH, REPORT_PATH, REQUEST_PATH)) or (
        method == "GET" and any(rule.fullmatch(path) for rule in (_SOURCE_REQUEST, _REGISTRY_SOURCE))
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
    validate_x509_certificate_chain(certificate)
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


class _utf8_byte_length(FunctionElement):
    """Вычисляет размер текста в байтах UTF-8 на PostgreSQL и SQLite."""

    type = Integer()
    inherit_cache = True


@compiles(_utf8_byte_length, "postgresql")
def _compile_utf8_byte_length_postgresql(element, compiler, **kw):
    """Компилирует подсчёт байтов UTF-8 через ``octet_length`` в PostgreSQL."""
    arg = compiler.process(next(iter(element.clauses)), **kw)
    return f"octet_length({arg})"


@compiles(_utf8_byte_length)
def _compile_utf8_byte_length_default(element, compiler, **kw):
    """Компилирует подсчёт байтов UTF-8 через приведение к BLOB для SQLite."""
    arg = compiler.process(next(iter(element.clauses)), **kw)
    return f"length(CAST({arg} AS BLOB))"


def _current_documents(document_id: int | None = None):
    """Строит ограниченный снимок последних редакций, включая отметки о блокировке старых версий."""
    dated = Document.system_name.regexp_match(r"_[0-9]{8}$")
    length = func.length(Document.system_name)
    name = case((dated, func.substr(Document.system_name, 1, length - 9)), else_=Document.short_name)
    date = case(
        (
            dated,
            func.substr(Document.system_name, length - 3, 4)
            .op("||")(func.substr(Document.system_name, length - 5, 2))
            .op("||")(func.substr(Document.system_name, length - 7, 2)),
        ),
        else_="",
    )
    revisions = (
        select(
            Document.id,
            Document.created_at,
            Document.system_name,
            Document.file_hash,
            Document.status,
            Document.raw_content,
            name.label("document_name"),
            _utf8_byte_length(cast(Document.raw_content, Text)).label("stored_size"),
            func.row_number().over(partition_by=name, order_by=(date.desc(), Document.id.desc())).label("version_rank"),
        )
        .where(
            Document.agent_name == _CORPUS,
            Document.raw_content.is_not(None),
            Document.status.in_(("completed", "processing", "checking", "error", "repealed")),
        )
        .cte("rag_revisions")
    )
    approved = select(revisions).where(revisions.c.version_rank == 1, revisions.c.status == "completed")
    if document_id is not None:
        approved = approved.where(revisions.c.id == document_id)
    bounded = approved.order_by(revisions.c.id.desc()).limit(_MAX_DOCUMENTS + 1).cte("rag_bounded")
    can_read = and_(
        func.count().over() <= _MAX_DOCUMENTS,
        bounded.c.stored_size <= _MAX_STORED_DOCUMENT_SIZE,
        func.sum(bounded.c.stored_size).over() <= _MAX_STORED_CORPUS_SIZE,
    )
    return select(
        bounded.c.id,
        bounded.c.created_at,
        bounded.c.system_name,
        bounded.c.file_hash,
        bounded.c.document_name,
        type_coerce(case((can_read, bounded.c.raw_content)), Document.raw_content.type).label("content"),
    )


async def _historical_revocations(db: AsyncSession, before: datetime) -> dict[str, datetime]:
    """Учитывает старые удаления, для которых база могла сохранить статус completed."""
    query = (
        select(
            AuditLog.timestamp,
            case((func.length(AuditLog.details) <= MAX_RAG_EVENT_CHARS, AuditLog.details)).label("details"),
        )
        .where(
            AuditLog.action == "RAG_DOCUMENTS_DELETE_SUBMITTED",
            AuditLog.status == "SUCCESS",
            AuditLog.timestamp >= before,
        )
        .order_by(AuditLog.id)
        .limit(_MAX_DELETE_EVENTS + 1)
    )
    events = (await db.execute(query)).all()
    if len(events) > _MAX_DELETE_EVENTS:
        raise ValueError("Превышен объём журнала отзывов")
    revoked: dict[str, datetime] = {}
    for timestamp, details in events:
        if details is None:
            raise ValueError("Недоступна запись журнала отзывов")
        event = json.loads(details)
        if not isinstance(event, dict) or not isinstance(event.get("agent"), str):
            raise ValueError("Некорректная запись журнала отзывов")
        if event["agent"] != _CORPUS:
            continue
        names = event.get("short_names")
        if not isinstance(names, list) or any(not isinstance(name, str) for name in names):
            raise ValueError("Некорректное имя в журнале отзывов")
        when = _utc(timestamp)
        for name in names:
            revoked[name] = max(when, revoked.get(name, when))
    return revoked


def _utc(value: datetime) -> datetime:
    """Нормализует дату журнала или документа для сравнения."""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _body(content: str) -> str:
    """Извлекает текст принятого Markdown и удаляет служебный заголовок."""
    return re.sub(r"\A---\r?\n.*?\r?\n---(?:\r?\n|\Z)", "", content, count=1, flags=re.DOTALL).strip()


async def _approved_documents(db: AsyncSession, document_id: int | None = None) -> list[_ApprovedDocument]:
    """Читает утверждённые записи и подтверждает их актуальность и точную версию."""
    try:
        rows = (await db.execute(_current_documents(document_id))).all()
        if not rows:
            return []
        if any(row.content is None or not row.created_at or not row.document_name for row in rows):
            raise ValueError("Снимок корпуса превышает лимит или содержит неполную запись")
        revoked = await _historical_revocations(db, min(_utc(row.created_at) for row in rows))
        approved = []
        total_plaintext_bytes = 0
        for row in rows:
            content_bytes = row.content.encode("utf-8")
            if len(content_bytes) > _MAX_DOCUMENT_SIZE:
                raise ValueError("Размер расшифрованного документа превышает допустимый предел")
            revoked_at = revoked.get(row.document_name)
            if revoked_at is not None and revoked_at >= _utc(row.created_at):
                continue
            total_plaintext_bytes += len(content_bytes)
            if total_plaintext_bytes > _MAX_CORPUS_SIZE:
                raise ValueError("Суммарный открытый размер корпуса превышает допустимый предел")
            if (
                _VERSION.fullmatch(row.file_hash or "") is None
                or hashlib.sha256(content_bytes).hexdigest() != row.file_hash
            ):
                raise ValueError("Контрольная сумма принятой версии не совпадает")
            title = " ".join((row.system_name or row.document_name).split())[:160] or str(row.id)
            approved.append(_ApprovedDocument(row.id, title, row.file_hash, _body(row.content)))
        return approved
    except Exception:
        raise HTTPException(status_code=503, detail=_UNAVAILABLE, headers=_NO_STORE) from None


def _terms(text: str) -> set[str]:
    """Выделяет термины без привязки к регистру и написанию ё."""
    return {match.casefold().replace("ё", "е") for match in _WORD.findall(text)}


def _snippet(document: _ApprovedDocument, terms: set[str]) -> tuple[int, str]:
    """Возвращает число совпавших терминов и выдержку вокруг первого совпадения."""
    text = " ".join(document.body.split())
    matches: set[str] = set()
    first = None
    for word in _WORD.finditer(text):
        normalized = word.group().casefold().replace("ё", "е")
        if normalized in terms:
            matches.add(normalized)
            if first is None:
                first = word.start()
    if first is None:
        return 0, ""
    start = max(0, first - 100)
    return len(matches), text[start : start + _MAX_SNIPPET].strip()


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
        if revision is None or generation is None:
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
    """Не подменяет отказ нового хранилища старой выдачей."""
    # Только автономный адаптер SQLite читает прежние документы. PostgreSQL всегда использует реестр.
    if db.get_bind().dialect.name == "sqlite":
        return None
    try:
        return await run_in_threadpool(
            _lookup, day, query, revision, generation, position, category, principal, offset, operation
        )
    except Exception:
        raise HTTPException(503, _UNAVAILABLE, headers=_NO_STORE) from None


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
            if not _REGISTRY_SOURCE.fullmatch(related.source):
                raise ValueError
            revision, version = related.source.rsplit("/", 2)[1:]
            generation, pos, when = version.split(".")
            day = date.fromisoformat(when) if when != "current" else datetime.now(_MOSCOW).date()
        except ValueError:
            raise HTTPException(422, "Некорректные параметры поиска", headers=_NO_STORE) from None
        found = await _registry(
            db, day, revision=revision, generation=generation, position=int(pos), operation=related.operation
        )
        if found is None:
            raise HTTPException(503, _UNAVAILABLE, headers=_NO_STORE)
        items = found
    else:
        query = params.query
        day = params.as_of or datetime.now(_MOSCOW).date()
        found = await _registry(db, day, query=query, category=params.category, principal=request.state.rag_principal)
        items = [(item, params.as_of or "current") for item in (getattr(found, "hits", found) or [])[:_MAX_HITS]]
    if found is None and db.get_bind().dialect.name != "sqlite":
        raise HTTPException(503, _UNAVAILABLE, headers=_NO_STORE)
    if found is not None or params.as_of is not None or params.category is not None:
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
    terms = _terms(query)
    if not terms:
        return _sign_response(JSONResponse({"hits": []}), nonce, canonical)
    scored = []
    for doc in await _approved_documents(db):
        score, snippet = _snippet(doc, terms)
        if score and snippet:
            scored.append((score, doc.id, doc, snippet))
    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    response = SearchResponse(
        hits=[
            SearchHit(
                document_id=str(doc.id),
                title=doc.title,
                version=doc.version,
                snippet=snippet,
                source_url=SOURCE_PATH.format(document_id=doc.id, version=doc.version),
            )
            for _, _, doc, snippet in scored[:_MAX_HITS]
        ]
    )
    return _sign_response(JSONResponse(response.model_dump(include={"hits"}, exclude_none=True)), nonce, canonical)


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
    day = datetime.now(_MOSCOW).date()
    if _REGISTRY_SOURCE.fullmatch(request.url.path):
        generation, *anchor, when = version.split(".")
        try:
            if when != "current":
                day = date.fromisoformat(when)
        except ValueError:
            raise HTTPException(422, "Некорректная дата", headers=_NO_STORE) from None
        source = await _registry(
            db,
            day,
            revision=document_id,
            generation=generation,
            position=int(anchor[0]) if anchor else None,
            **({"offset": int(anchor[1])} if len(anchor) == 2 else {}),
        )
        if not source:
            raise HTTPException(404, "Источник недоступен", headers=_NO_STORE)
        return _sign_response(PlainTextResponse(source), nonce, canonical)
    if not _SOURCE_REQUEST.fullmatch(request.url.path) or int(document_id) > 2_147_483_647:
        raise HTTPException(422, "Некорректная ссылка", headers=_NO_STORE)
    if db.get_bind().dialect.name != "sqlite":
        raise HTTPException(404, "Источник недоступен", headers=_NO_STORE)
    docs = await _approved_documents(db, int(document_id))
    if not docs or docs[0].version != version:
        raise HTTPException(status_code=404, detail="Источник недоступен", headers=_NO_STORE)
    return _sign_response(PlainTextResponse(docs[0].body), nonce, canonical)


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
    try:
        saved = await run_in_threadpool(request.app.state.redis.setex, REPORT_KEY, REPORT_TTL, core.model_dump_json())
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
