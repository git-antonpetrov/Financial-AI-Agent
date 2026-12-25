"""Открывает реестр и общие настройки очереди только авторизованным администраторам."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator
from starlette.concurrency import run_in_threadpool

from src.admin.servers.app.db import database
from src.admin.servers.app.security import CurrentUser, Permission, require_permission, resolve_encryption_key
from src.admin.servers.app.services.document_admin import (
    OriginFilter,
    ReviewConflictError,
    cancel_revision,
    confirm_review,
    details,
    overview,
    restart,
)
from src.admin.servers.app.services.registry_store import open_registry_store, registry_connection
from src.admin.servers.shared.db import audit
from src.admin.servers.shared.documents.registry import Registry
from src.common.logging import log_warning


def _no_cache(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


def _utc(value: datetime | None) -> datetime | None:
    """Нормализует метку времени фильтра к часовому поясу UTC."""
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _clean_text(value: str | None) -> str | None:
    """Обрезает пробелы в строковом фильтре и переводит пустое значение в None."""
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned or None


router = APIRouter(prefix="/api/documents", tags=["Реестр"], dependencies=[Depends(_no_cache)])
_READ = [Depends(require_permission(Permission.DOCUMENTS_READ))]
_WRITE = [Depends(require_permission(Permission.DOCUMENTS_WRITE))]


class Limit(BaseModel):
    """Принимает только целое число в диапазоне мест очереди PostgreSQL."""

    model_config = ConfigDict(extra="forbid")
    limit: int = Field(strict=True, ge=1, le=32)


class ReviewItemConfirm(BaseModel):
    """Передаёт подтверждённый оператором фрагмент текста внутри конкретного блока."""

    model_config = ConfigDict(extra="forbid")
    block_id: str = Field(min_length=1, max_length=256)
    span_start: int = Field(strict=True, ge=0)
    span_end: int = Field(strict=True, ge=0)
    text: str = Field(max_length=4096)

    @model_validator(mode="after")
    def check_span(self) -> "ReviewItemConfirm":
        """Проверяет корректность порядка границ заменяемого фрагмента."""
        if self.span_end < self.span_start:
            raise ValueError("Конец фрагмента не может быть меньше начала")
        return self


class ConfirmReviewRequest(BaseModel):
    """Передаёт набор подтверждённых оператором фрагментов для снятия статуса needs_review."""

    model_config = ConfigDict(extra="forbid")
    review_result_id: UUID
    items: list[ReviewItemConfirm] = Field(min_length=1, max_length=5000)


async def _audit_revision(actor: str, revision_id: str, action: str, **details: str | int) -> None:
    """Фиксирует в журнале аудита действие с редакцией без раскрытия текста."""
    try:
        async with database.async_session() as db:
            await audit.log_audit_event(
                db,
                actor=actor,
                action=action,
                status="SUCCESS",
                resource=f"revision:{revision_id}",
                details={"revision_id": revision_id, **details},
            )
    except Exception as exc:
        log_warning("Audit", f"Не удалось записать аудит редакции: {type(exc).__name__}")


@contextmanager
def _session():
    try:
        with registry_connection() as db:
            yield db
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503, "Реестр документов временно недоступен.") from None


@router.get("/processing-limit", dependencies=_READ)
def read_limit() -> Limit:
    """Читает сохранённое ограничение для всех рабочих станций."""
    with _session() as db, db.cursor() as cur:
        cur.execute("SELECT file_limit FROM document_registry.worker_settings")
        return Limit(limit=cur.fetchone()[0])


@router.put("/processing-limit", dependencies=_WRITE)
def write_limit(body: Limit) -> Limit:
    """Меняет допуск новых заданий без прерывания занятых мест."""
    with _session() as db, db, db.cursor() as cur:
        cur.execute("UPDATE document_registry.worker_settings SET file_limit=%s RETURNING file_limit", (body.limit,))
        return Limit(limit=cur.fetchone()[0])


@router.get("/registry")
def page(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=2**31 - 1),
    source_type: Literal["manual", "agent_request", "unknown"] | None = Query(default=None),
    agent_name: str | None = Query(default=None, min_length=1, max_length=100),
    request_id: int | None = Query(default=None, ge=1),
    has_justification: bool | None = Query(default=None),
    uploaded_by: str | None = Query(default=None, min_length=1, max_length=255),
    uploaded_from: datetime | None = Query(default=None),
    uploaded_to: datetime | None = Query(default=None),
    current_user: CurrentUser = Depends(require_permission(Permission.DOCUMENTS_READ)),
) -> dict:
    """Возвращает страницу редакций без текста с серверной фильтрацией по основаниям."""
    start = _utc(uploaded_from)
    end = _utc(uploaded_to)
    if start is not None and end is not None and start >= end:
        raise HTTPException(422, "Дата начала интервала должна быть меньше даты окончания.")
    filters = OriginFilter(
        source_type=source_type,
        agent_name=_clean_text(agent_name),
        request_id=request_id,
        has_justification=has_justification,
        uploaded_by=_clean_text(uploaded_by),
        uploaded_from=start,
        uploaded_to=end,
    )
    can_read_requests = current_user.has_permission(Permission.REQUESTS_READ)
    with _session() as db:
        return overview(
            Registry(db, resolve_encryption_key()),
            None,
            limit,
            offset,
            filters=filters,
            can_read_requests=can_read_requests,
        )


def _item(db, revision: str, *, preview: bool = False) -> dict:
    items = overview(Registry(db, resolve_encryption_key()), revision, 1, 0, preview=preview)["items"]
    if not items:
        raise HTTPException(404, "Редакция не найдена.")
    return items[0]


@router.get("/registry/{revision}/status", dependencies=_READ)
def status(revision: UUID) -> dict:
    """Получает состояние редакции без чтения артефакта."""
    with _session() as db:
        return _item(db, str(revision))


@router.get("/registry/{revision}")
def card(
    revision: UUID,
    origins_limit: int = Query(20, ge=1, le=100),
    origins_offset: int = Query(0, ge=0),
    current_user: CurrentUser = Depends(require_permission(Permission.DOCUMENTS_READ)),
) -> dict:
    """Показывает опубликованный результат, до первой публикации — последний успешный."""
    can_read_requests = current_user.has_permission(Permission.REQUESTS_READ)
    with _session() as db:
        item = _item(db, str(revision), preview=True)
        return details(
            open_registry_store(db),
            str(revision),
            item,
            can_read_requests=can_read_requests,
            origins_limit=origins_limit,
            origins_offset=origins_offset,
        )


@router.get("/registry/{revision}/original", dependencies=_READ)
def original(revision: UUID) -> StreamingResponse:
    """Передаёт содержимое после проверки хеша и размера с диска."""
    stack = ExitStack()
    with _session() as db:
        _item(db, str(revision))
        snapshot = stack.enter_context(open_registry_store(db).original(str(revision)))

    def chunks() -> Iterator[bytes]:
        with stack:
            while part := snapshot.read(1 << 20):
                yield part

    return StreamingResponse(
        chunks(), media_type="application/octet-stream",
        headers={"Cache-Control": "no-store", "Content-Disposition": "attachment"},
    )


def _run_confirm_review(revision_id: str, items: list[dict], review_result_id: str) -> str:
    """Выполняет синхронное подтверждение проверки и строгую запись нового результата."""
    with _session() as db:
        try:
            return confirm_review(open_registry_store(db), revision_id, items, review_result_id)
        except LookupError:
            raise HTTPException(404, "Редакция не найдена.") from None
        except ReviewConflictError as exc:
            raise HTTPException(409, str(exc)) from None
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None


@router.post("/registry/{revision}/confirm-review")
async def confirm_review_endpoint(
    revision: UUID,
    body: ConfirmReviewRequest,
    current_user: CurrentUser = Depends(require_permission(Permission.DOCUMENTS_WRITE)),
) -> dict:
    """Подтверждает спорные фрагменты редакции и ставит чистый результат в очередь индексации."""
    revision_id = str(revision)
    payload = [item.model_dump() for item in body.items]
    new_result_id = await run_in_threadpool(_run_confirm_review, revision_id, payload, str(body.review_result_id))
    await _audit_revision(
        current_user.username, revision_id, "DOCUMENT_REVIEW_CONFIRMED",
        result_id=new_result_id, items_count=len(payload),
    )
    return {"status": "queued", "result_id": new_result_id}


def _run_cancel(revision_id: str) -> str:
    """Отменяет задание редакции в отдельном потоке."""
    with _session() as db:
        try:
            return cancel_revision(db, revision_id)
        except LookupError:
            raise HTTPException(404, "Задание редакции не найдено.") from None
        except ValueError:
            raise HTTPException(409, "Задание уже нельзя отменить.") from None


@router.post("/registry/{revision}/cancel")
async def cancel(
    revision: UUID,
    current_user: CurrentUser = Depends(require_permission(Permission.DOCUMENTS_WRITE)),
) -> dict:
    """Фиксирует отмену задания редакции в журнале аудита."""
    status = await run_in_threadpool(_run_cancel, str(revision))
    await _audit_revision(current_user.username, str(revision), "DOCUMENT_REVISION_CANCELLED")
    return {"status": status}


@router.post("/registry/{revision}/{operation}", dependencies=_WRITE)
def repeat(revision: UUID, operation: Literal["reprocess", "reindex"]) -> dict:
    """Возвращает редакцию в очередь."""
    with _session() as db:
        try:
            return {"status": restart(db, str(revision), operation == "reindex")}
        except LookupError:
            raise HTTPException(404, "Задание редакции не найдено.") from None
        except ValueError:
            raise HTTPException(409, "Дождись завершения задания или повтори обработку оригинала.") from None
