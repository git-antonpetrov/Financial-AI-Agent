"""Предоставляет каталог и реестр документов."""

from datetime import UTC, datetime
from typing import Literal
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


class ReviewConfirmItem(BaseModel):
    """Описывает подтверждённое исправление одного спорного фрагмента."""

    block_id: str = Field(min_length=1, max_length=256)
    span_start: int = Field(strict=True, ge=0)
    span_end: int = Field(strict=True, ge=0)
    text: str = Field(max_length=4096)


class ReviewConfirmRequest(BaseModel):
    """Передаёт список подтверждённых исправлений редакции."""

    review_result_id: uuid.UUID
    items: list[ReviewConfirmItem] = Field(min_length=1, max_length=5000)


_SAFE_DETAIL_MAX_LENGTH = 300
_SENSITIVE_DETAIL_MARKERS = (
    "access_token",
    "refresh_token",
    "local_secret",
    "password",
    "private_key",
    "totp_secret",
    "bearer ",
    "traceback",
    "exception",
    "sqlalchemy",
    "psycopg",
    'file "',
    "\\src\\",
    "/src/",
)


def _safe_error_detail(response: requests.Response | None) -> str | None:
    """Извлекает короткое прикладное сообщение сервера для 409/422 без утечки секретов и трассировок."""
    if response is None:
        return None
    try:
        payload = response.json()
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    detail = payload.get("detail")
    if not isinstance(detail, str):
        return None
    cleaned = detail.strip()
    if not cleaned or len(cleaned) > _SAFE_DETAIL_MAX_LENGTH or "\n" in cleaned or "\r" in cleaned:
        return None
    lowered = cleaned.lower()
    if any(marker in lowered for marker in _SENSITIVE_DETAIL_MARKERS):
        return None
    return cleaned


def _registry_request(client: Client, method: str, path: str, **options) -> requests.Response:
    """Выполняет запрос к реестру, пробрасывая безопасный detail для 409/422 и скрывая прочие отказы."""
    try:
        return documents.document_request(client, method, "/api/documents/" + path, **options)
    except SessionExpiredError:
        raise HTTPException(401, "Session expired") from None
    except requests.HTTPError as exc:
        code = exc.response.status_code if exc.response is not None else 502
        if code in (409, 422):
            detail = _safe_error_detail(exc.response)
            if detail is not None:
                raise HTTPException(code, detail) from None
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


def _utc(value: datetime | None) -> datetime | None:
    """Нормализует дату фильтра к UTC перед проверкой и передачей серверу."""
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


@router.get("/api/local/documents/registry")
def registry_page(
    client: Client,
    limit: int = Query(20, ge=1, le=50),
    offset: int = Query(0, ge=0),
    source_type: Literal["manual", "agent_request", "unknown"] | None = Query(default=None),
    agent_name: str | None = Query(default=None, min_length=1, max_length=100),
    request_id: int | None = Query(default=None, ge=1),
    has_justification: bool | None = Query(default=None),
    uploaded_by: str | None = Query(default=None, min_length=1, max_length=255),
    uploaded_from: datetime | None = Query(default=None),
    uploaded_to: datetime | None = Query(default=None),
) -> dict:
    """Запрашивает страницу редакций с серверной фильтрацией по основаниям."""
    start = _utc(uploaded_from)
    end = _utc(uploaded_to)
    if start is not None and end is not None and start >= end:
        raise HTTPException(422, "Дата начала интервала должна быть меньше даты окончания.")
    params: dict[str, object] = {"limit": limit, "offset": offset}
    if source_type is not None:
        params["source_type"] = source_type
    clean_agent = agent_name.strip() if agent_name is not None else ""
    if clean_agent:
        params["agent_name"] = clean_agent
    if request_id is not None:
        params["request_id"] = request_id
    if has_justification is not None:
        params["has_justification"] = str(has_justification).lower()
    clean_uploader = uploaded_by.strip() if uploaded_by is not None else ""
    if clean_uploader:
        params["uploaded_by"] = clean_uploader
    if start is not None:
        params["uploaded_from"] = start.isoformat()
    if end is not None:
        params["uploaded_to"] = end.isoformat()
    return _registry_request(client, "GET", "registry", params=params).json()


@router.get("/api/local/documents/registry/{revision}")
def registry_entry(
    client: Client,
    revision: uuid.UUID,
    origins_limit: int = Query(20, ge=1, le=100),
    origins_offset: int = Query(0, ge=0),
) -> dict:
    """Получает карточку редакции вместе со страницей оснований загрузки."""
    params = {"origins_limit": origins_limit, "origins_offset": origins_offset}
    return _registry_request(client, "GET", f"registry/{revision}", params=params).json()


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


@router.post("/api/local/documents/registry/{revision}/confirm-review")
def confirm_registry_review(client: Client, revision: uuid.UUID, payload: ReviewConfirmRequest) -> dict:
    """Передаёт подтверждённые исправления спорных фрагментов редакции на сервер."""
    return _registry_request(
        client, "POST", f"registry/{revision}/confirm-review", json=payload.model_dump(mode="json")
    ).json()


@router.post("/api/local/documents/registry/{revision}/cancel")
def cancel_registry_revision(client: Client, revision: uuid.UUID) -> dict:
    """Отменяет обработку редакции на сервере."""
    return _registry_request(client, "POST", f"registry/{revision}/cancel").json()


@router.post("/api/local/documents/registry/{revision}/{action}")
def registry_action(client: Client, revision: uuid.UUID, action: str) -> dict:
    """Разрешает только обработку и переиндексацию."""
    if action not in {"reprocess", "reindex"}:
        raise HTTPException(404)
    return _registry_request(client, "POST", f"registry/{revision}/{action}").json()


_DOCUMENT_STATUS = "^(|applicable|not_applicable|informational|unknown)$"


@router.get("/api/local/documents")
def local_documents(
    client: Client,
    limit: int = Query(50, ge=1, le=50),
    offset: int = Query(0, ge=0),
    status: str = Query("", pattern=_DOCUMENT_STATUS),
) -> dict:
    """Возвращает страницу опубликованного каталога с фильтром по legal_status."""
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
    """Ищет опубликованные документы без передачи строки поиска в журнале URL."""
    params: dict[str, int | str] = {"limit": limit, "offset": offset}
    if status:
        params["status"] = status
    return dashboard_report(client, "/api/documents", params, query.q)


@router.get("/api/local/documents/history")
def local_document_history(client: Client, limit: int = Query(50, ge=1, le=50), offset: int = Query(0, ge=0)) -> dict:
    """Возвращает страницу истории загрузок и отмен."""
    return dashboard_report(client, "/api/documents/history", {"limit": limit, "offset": offset})
