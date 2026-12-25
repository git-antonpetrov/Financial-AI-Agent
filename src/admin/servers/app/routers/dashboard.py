"""Отдаёт авторизованному клиенту показатели платформы, каталог и историю RAG."""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Literal

from asyncpg import PostgresError
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response
from pydantic import BaseModel
from redis.exceptions import RedisError
from sqlalchemy import Result, Select, case, func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from src.admin.servers.app.db.database import get_db
from src.admin.servers.shared.db.models import MAX_RAG_EVENT_CHARS, AuditLog
from src.admin.servers.app.security import CurrentUser, Permission, Role, require_permission, resolve_encryption_key
from src.admin.servers.app.services.document_admin import catalog as published_catalog
from src.admin.servers.app.services.monitoring.diagnostics import Certificate, Check, diagnostics
from src.admin.servers.app.services.monitoring.network_catalog import NetworkReference, read_network_catalog
from src.admin.servers.app.services.monitoring.snapshot import Snapshot, read_snapshot
from src.admin.servers.app.services.registry_store import registry_connection
from src.admin.servers.shared.db.rag_schemas import REPORT_KEY, REPORT_TTL, Core
from src.admin.servers.shared.documents.registry import Registry
from src.admin.servers.shared.security._state import get_redis_blacklist

_CATALOG_STATUSES = frozenset({"applicable", "not_applicable", "informational", "unknown"})

_UPLOAD = "RAG_DOCUMENT_SUBMITTED"
_DELETE = "RAG_DOCUMENTS_DELETE_SUBMITTED"


def _disable_cache(response: Response) -> None:
    """Запрещает HTTP-кэшу хранить результаты чтения панели."""
    response.headers["Cache-Control"] = "no-store"


router = APIRouter(prefix="/api", tags=["Dashboard"], dependencies=[Depends(_disable_cache)])


class Monitoring(BaseModel):
    """Разделяет состояние снимка хоста и независимые проверки из API."""

    status: Literal["ok", "stale", "unavailable"]
    snapshot: Snapshot | None
    certificates: list[Certificate]
    checks: list[Check]
    core: Core | None
    network_catalog: list[NetworkReference] | None = None


class DocumentItem(BaseModel):
    """Возвращает метаданные опубликованной редакции без текста документа."""

    revision_id: str
    document_id: str
    filename: str
    file_hash: str
    created_at: datetime | None
    published_at: datetime | None
    publication: Literal["published"]
    legal_status: Literal["applicable", "not_applicable", "informational", "unknown"]


class DocumentPage(BaseModel):
    """Описывает страницу каталога документов."""

    total: int
    items: list[DocumentItem]


class HistoryItem(BaseModel):
    """Представляет принятое задание без подписи, nonce и произвольных метаданных."""

    id: int
    created_at: datetime
    actor: str
    action: Literal["upload", "delete"]
    agent_name: str | None
    collection: str | None
    targets: list[str]
    target_count: int
    reason: str | None
    receipt_id: str | None


class HistoryPage(BaseModel):
    """Описывает страницу журнала приёма подписанных запросов."""

    total: int
    items: list[HistoryItem]


@router.get("/monitoring")
async def monitoring(
    user: CurrentUser = Depends(require_permission(Permission.MONITORING_READ)),
) -> Monitoring:
    """Загружает ограниченный снимок и проверяет связи из административного API."""
    certificates, checks = await diagnostics()
    (state, snapshot), catalog = await asyncio.gather(
        asyncio.to_thread(read_snapshot), asyncio.to_thread(read_network_catalog),
    )
    if snapshot is not None and catalog is not None:
        expected = {(edge.origin, edge.to, edge.port, edge.network) for edge in catalog if edge.boundary is None}
        links = [link.model_copy(update={
            "expected": link.source_network == link.target_network
            and (link.source, link.target, link.port, link.source_network) in expected,
        }) for link in snapshot.links]
        snapshot = snapshot.model_copy(update={"links": links})
    if snapshot is not None and user.role == Role.SUPERADMIN:
        events = [event.model_copy(update={"message": event.detail or event.message}) for event in snapshot.events]
        snapshot = snapshot.model_copy(update={"events": events})
    core = None
    client = get_redis_blacklist()
    if client is not None:
        try:
            raw = await asyncio.to_thread(client.get, REPORT_KEY)
            if raw:
                candidate = Core.model_validate_json(raw)
                age = datetime.now(UTC) - candidate.checked_at
                if timedelta() <= age <= timedelta(seconds=REPORT_TTL):
                    core = candidate
        except (RedisError, OSError, ValueError, TypeError):
            core = None
    rag = Check(name="RAG", checked_at=core.checked_at, status="ok") if core else Check(name="RAG", checked_at=None)
    return Monitoring(
        status=state, snapshot=snapshot, certificates=certificates, checks=[*checks, rag],
        core=core, network_catalog=catalog,
    )


@router.get("/documents", dependencies=[Depends(require_permission(Permission.DOCUMENTS_READ))])
async def documents(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=2**31 - 1),
    status: str = Query("", max_length=40),
) -> DocumentPage:
    """Возвращает страницу опубликованных редакций с фильтром по legal_status."""
    return await _document_page(limit, offset, status, "")


@router.get("/documents/legal-issues", dependencies=[Depends(require_permission(Permission.DOCUMENTS_READ))])
async def legal_issues(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=2**31 - 1),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    """Возвращает проблемы последней проверки каждой редакции без раскрытия текста."""
    statement = text("""
        WITH latest AS (
            SELECT DISTINCT ON (revision_id) revision_id,generation_id,checked_at,issues
            FROM document_registry.legal_records JOIN document_registry.index_generations USING(generation_id)
            ORDER BY revision_id,ordinal DESC
        )
        SELECT revision_id,generation_id,checked_at,issues[1:100] AS issues FROM latest
        WHERE cardinality(issues)>0 ORDER BY checked_at DESC,revision_id LIMIT :limit OFFSET :offset
    """)
    try:
        rows = await db.execute(statement, {"limit": limit, "offset": offset})
        return [dict(row) for row in rows.mappings()]
    except (SQLAlchemyError, PostgresError, OSError):
        raise HTTPException(status_code=503, detail="Данные проверок временно недоступны") from None


@router.post("/documents/search", dependencies=[Depends(require_permission(Permission.DOCUMENTS_READ))])
async def search_documents(
    q: str = Body(..., embed=True, max_length=128),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=2**31 - 1),
    status: str = Query("", max_length=40),
) -> DocumentPage:
    """Принимает поисковый текст в теле запроса, чтобы он не попадал в журнал URL."""
    return await _document_page(limit, offset, status, q)


async def _read_page(db: AsyncSession, count: Select, query: Select) -> tuple[int, Result]:
    """Исключает параметры и сообщения драйвера из ответа и трассировки при отказе БД."""
    try:
        return await db.scalar(count), await db.execute(query)
    except (SQLAlchemyError, PostgresError, OSError):
        raise HTTPException(status_code=503, detail="Данные каталога временно недоступны") from None


def _catalog_status(status: str) -> str:
    """Принимает пустой фильтр каталога или одно из значений legal_status."""
    if status and status not in _CATALOG_STATUSES:
        raise HTTPException(status_code=422, detail="Недопустимый статус каталога")
    return status


def _read_catalog(limit: int, offset: int, status: str, query: str) -> DocumentPage:
    """Читает опубликованные редакции реестра и скрывает отказ хранилища."""
    try:
        with registry_connection() as db:
            page = published_catalog(Registry(db, resolve_encryption_key()), limit, offset, status, query)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=503, detail="Данные каталога временно недоступны") from None
    return DocumentPage(total=page["total"], items=[DocumentItem.model_validate(item) for item in page["items"]])


async def _document_page(limit: int, offset: int, status: str, q: str) -> DocumentPage:
    """Отдаёт страницу каталога опубликованных редакций реестра."""
    return await run_in_threadpool(_read_catalog, limit, offset, _catalog_status(status), q)


def _text(value: object) -> str | None:
    """Сокращает отображаемое значение и убирает разрывы строк."""
    if not isinstance(value, str):
        return None
    return " ".join(value[:512].split()) or None


def _event(row) -> HistoryItem:
    """Извлекает только известные поля, сохраняя старые события без причины."""
    try:
        details = json.loads(row.details or "{}")
    except (ValueError, RecursionError):
        details = {}
    if not isinstance(details, dict):
        details = {}
    upload = row.action == _UPLOAD
    names = [details.get("document_title")] if upload else details.get("short_names")
    if not isinstance(names, list):
        names = []
    targets = [target for value in names if (target := _text(value))]
    return HistoryItem(
        id=row.id, created_at=row.timestamp, actor=row.actor,
        action="upload" if upload else "delete",
        agent_name=_text(details.get("agent")), collection=_text(details.get("collection")),
        targets=targets[:100], target_count=len(targets), reason=_text(details.get("reason")),
        receipt_id=_text(details.get("receipt_id")),
    )


@router.get("/documents/history", dependencies=[Depends(require_permission(Permission.AUDIT_READ))])
async def history(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=2**31 - 1),
    db: AsyncSession = Depends(get_db),
) -> HistoryPage:
    """Выбирает принятые запросы RAG отдельно от других событий аудита."""
    conditions = (AuditLog.action.in_((_UPLOAD, _DELETE)), AuditLog.status == "SUCCESS")
    count = select(func.count(AuditLog.id)).where(*conditions)
    query = (
        select(
            AuditLog.id, AuditLog.timestamp, AuditLog.actor, AuditLog.action,
            case((func.length(AuditLog.details) <= MAX_RAG_EVENT_CHARS, AuditLog.details)).label("details"),
        )
        .where(*conditions)
        .order_by(AuditLog.id.desc())
        .offset(offset)
        .limit(limit)
    )
    total, rows = await _read_page(db, count, query)
    return HistoryPage(total=total, items=[_event(row) for row in rows])
