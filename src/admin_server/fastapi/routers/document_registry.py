"""Открывает реестр и общие настройки очереди только авторизованным администраторам."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from .document_upload import Registry, open_registry_store, registry_connection, resolve_encryption_key

if __package__ == "routers":
    from core.document_admin import details, overview, restart
    from security import Permission, require_permission
else:
    from src.admin_server.core.document_admin import details, overview, restart
    from ..security import Permission, require_permission


def _no_cache(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


router = APIRouter(prefix="/api/documents", tags=["Реестр"], dependencies=[Depends(_no_cache)])
_READ = [Depends(require_permission(Permission.DOCUMENTS_READ))]
_WRITE = [Depends(require_permission(Permission.DOCUMENTS_WRITE))]


class Limit(BaseModel):
    """Принимает только целое число в диапазоне мест очереди PostgreSQL."""

    model_config = ConfigDict(extra="forbid")
    limit: int = Field(strict=True, ge=1, le=32)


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


@router.get("/registry", dependencies=_READ)
def page(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=2**31 - 1)) -> dict:
    """Возвращает страницу редакций без текста."""
    with _session() as db:
        return overview(Registry(db, resolve_encryption_key()), None, limit, offset)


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


@router.get("/registry/{revision}", dependencies=_READ)
def card(revision: UUID) -> dict:
    """Показывает опубликованный результат, до первой публикации — последний успешный."""
    with _session() as db:
        item = _item(db, str(revision), preview=True)
        return details(open_registry_store(db), str(revision), item)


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


@router.post("/registry/{revision}/{operation}", dependencies=_WRITE)
def repeat(revision: UUID, operation: Literal["reprocess", "reindex"]) -> dict:
    """Возвращает редакцию в общую очередь без изменения текущей публикации."""
    with _session() as db:
        try:
            return {"status": restart(db, str(revision), operation == "reindex")}
        except LookupError:
            raise HTTPException(404, "Задание редакции не найдено.") from None
        except ValueError:
            raise HTTPException(409, "Дождись завершения задания или повтори обработку оригинала.") from None
