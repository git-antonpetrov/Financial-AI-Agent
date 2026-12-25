"""Предоставляет подписанные маршруты поиска и чтения актуальных редакций базы знаний."""

from contextlib import closing
from datetime import date, datetime, timedelta, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from src.admin.servers.rag.api.signed import NO_STORE_HEADERS, read_request_body, sign_response, verified_request
from src.admin.servers.shared.db import database
from src.admin.servers.shared.db.database import connect_sync, get_db
from src.admin.servers.shared.security.encryption import resolve_encryption_key
from src.common.wire.rag import SOURCE_PATTERN, SOURCE_PREFIX

SEARCH_PATH = "/api/v1/rag/search"
SOURCE_PATH = SOURCE_PREFIX + "{document_id}/{version}"
_MOSCOW = timezone(timedelta(hours=3))
_MAX_HITS = 5
_MAX_SNIPPET = 8192
_MAX_REQUEST_SIZE = 64 * 1024
_UNAVAILABLE = "Актуальное состояние базы знаний недоступно"

router = APIRouter(tags=["RAG Search"])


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
        connect_sync(
            host=database.DB_HOST,
            dbname=database.POSTGRES_DB,
            user=database.POSTGRES_USER,
            password=database.POSTGRES_PASSWORD,
            statement_timeout_ms=10000,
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
        raise HTTPException(503, _UNAVAILABLE, headers=NO_STORE_HEADERS) from None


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
    body = await read_request_body(request, _MAX_REQUEST_SIZE)
    nonce, canonical = await verified_request(request, body)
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
            raise HTTPException(422, "Некорректные параметры поиска", headers=NO_STORE_HEADERS) from None
        found = await _registry(
            db, day, revision=revision, generation=generation, position=position, operation=related.operation
        )
        if found is None:
            raise HTTPException(503, _UNAVAILABLE, headers=NO_STORE_HEADERS)
        items = found
    else:
        query = params.query
        day = params.as_of or datetime.now(_MOSCOW).date()
        found = await _registry(db, day, query=query, category=params.category, principal=request.state.rag_principal)
        if found is None:
            raise HTTPException(503, _UNAVAILABLE, headers=NO_STORE_HEADERS)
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
            return sign_response(response, nonce, canonical)
        if len(result.hits) > 1:
            result.hits.pop()
        else:
            raise HTTPException(503, _UNAVAILABLE, headers=NO_STORE_HEADERS)


@router.get(SOURCE_PATH, response_class=PlainTextResponse)
async def read_rag_source(
    request: Request,
    document_id: Annotated[str, Path(max_length=36)],
    version: Annotated[str, Path(max_length=80)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    """Возвращает точную редакцию источника после повторной проверки её актуальности."""
    body = await read_request_body(request, 0)
    nonce, canonical = await verified_request(request, body)
    if not SOURCE_PATTERN.fullmatch(request.url.path):
        raise HTTPException(422, "Некорректная ссылка", headers=NO_STORE_HEADERS)
    try:
        generation, position, offset, day = _parse_version(version)
    except ValueError:
        raise HTTPException(422, "Некорректная дата", headers=NO_STORE_HEADERS) from None
    source = await _registry(
        db,
        day,
        revision=document_id,
        generation=generation,
        position=position,
        **({"offset": offset} if offset is not None else {}),
    )
    if not source:
        raise HTTPException(404, "Источник недоступен", headers=NO_STORE_HEADERS)
    return sign_response(PlainTextResponse(source), nonce, canonical)
