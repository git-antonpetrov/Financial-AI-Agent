"""Предоставляет каталог и реестр документов."""

import uuid

import requests
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from ..documents.limits import descriptor
from ..remote import documents
from ..remote.errors import RemoteClientError, SessionExpiredError
from .dependencies import Client
from .reports import dashboard_report

router = APIRouter()


class ServerLimit(BaseModel):
    """Проверяет значение общего допуска."""

    limit: int = Field(strict=True, ge=1, le=32)


def _registry_request(client: Client, method: str, path: str, **options) -> requests.Response:
    """Скрывает детали отказа."""
    try:
        return documents.document_request(client, method, "/api/documents/" + path, **options)
    except SessionExpiredError:
        raise HTTPException(401, "Session expired") from None
    except requests.HTTPError as exc:
        code = exc.response.status_code if exc.response is not None else 502
        raise HTTPException(code, "Document operation unavailable") from None
    except (RemoteClientError, requests.RequestException, ValueError):
        raise HTTPException(502, "Document operation unavailable") from None


def _limit(client: Client, payload: dict) -> dict:
    """Делает право изменения видимым, окончательное решение остаётся на сервере."""
    editable = client.public_identity()[3] in ("superadmin", "operator")
    return {**payload, "limits": {"server": descriptor(payload["limit"], editable)}}


@router.get("/api/local/documents/processing-limit")
def get_processing_limit(client: Client) -> dict:
    """Читает подтверждённый сервером допуск."""
    return _limit(client, _registry_request(client, "GET", "processing-limit").json())


@router.post("/api/local/documents/processing-limit")
def set_processing_limit(client: Client, value: ServerLimit) -> dict:
    """Меняет лимит для всех администраторов."""
    return _limit(client, _registry_request(client, "PUT", "processing-limit", json=value.model_dump()).json())


@router.get("/api/local/documents/registry")
def registry_page(client: Client, limit: int = Query(20, ge=1, le=50), offset: int = Query(0, ge=0)) -> dict:
    """Запрашивает страницу редакций."""
    return _registry_request(client, "GET", "registry", params={"limit": limit, "offset": offset}).json()


@router.get("/api/local/documents/registry/{revision}")
def registry_entry(client: Client, revision: uuid.UUID) -> dict:
    """Получает карточку редакции."""
    return _registry_request(client, "GET", f"registry/{revision}").json()


@router.get("/api/local/documents/registry/{revision}/status")
def registry_progress(client: Client, revision: uuid.UUID) -> dict:
    """Читает стадию обработки и статус публикации."""
    return _registry_request(client, "GET", f"registry/{revision}/status").json()


@router.get("/api/local/documents/registry/{revision}/original")
def registry_original(client: Client, revision: uuid.UUID) -> StreamingResponse:
    """Передаёт оригинал потоком без заголовков сервера."""
    from starlette.background import BackgroundTask

    response = _registry_request(client, "GET", f"registry/{revision}/original", stream=True)
    return StreamingResponse(
        response.iter_content(65536),
        media_type="application/octet-stream",
        background=BackgroundTask(response.close),
    )


@router.post("/api/local/documents/registry/{revision}/{action}")
def registry_action(client: Client, revision: uuid.UUID, action: str) -> dict:
    """Разрешает только обработку и переиндексацию."""
    if action not in {"reprocess", "reindex"}:
        raise HTTPException(404)
    return _registry_request(client, "POST", f"registry/{revision}/{action}").json()


_DOCUMENT_STATUS = "^(|checking|processing|completed|error|repealed|old_version)$"


@router.get("/api/local/documents")
def local_documents(
    client: Client,
    limit: int = Query(50, ge=1, le=50),
    offset: int = Query(0, ge=0),
    status: str = Query("", pattern=_DOCUMENT_STATUS),
) -> dict:
    """Возвращает страницу каталога с заданными фильтрами."""
    params: dict[str, int | str] = {"limit": limit, "offset": offset}
    if status:
        params["status"] = status
    return dashboard_report(client, "/api/documents", params)


class CatalogSearch(BaseModel):
    """Принимает поисковый запрос только в теле сообщения."""

    q: str = Field(min_length=1, max_length=100)


@router.post("/api/local/documents/search")
def local_search_documents(
    client: Client,
    query: CatalogSearch,
    limit: int = Query(50, ge=1, le=50),
    offset: int = Query(0, ge=0),
    status: str = Query("", pattern=_DOCUMENT_STATUS),
) -> dict:
    """Ищет документы без передачи строки поиска в журнале URL."""
    params: dict[str, int | str] = {"limit": limit, "offset": offset}
    if status:
        params["status"] = status
    return dashboard_report(client, "/api/documents", params, query.q)


@router.get("/api/local/documents/history")
def local_document_history(client: Client, limit: int = Query(50, ge=1, le=50), offset: int = Query(0, ge=0)) -> dict:
    """Возвращает страницу истории загрузок и отмен."""
    return dashboard_report(client, "/api/documents/history", {"limit": limit, "offset": offset})
