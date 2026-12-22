"""Преобразует ошибки удалённых вызовов в ответы IPC."""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import NoReturn
from uuid import uuid4

import requests
from fastapi import HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as HTTPError

from ..remote.errors import AuthenticationError, RemoteClientError, SessionExpiredError

_AUTH_CODES = {
    "errorEmptyOtp", "errorBadOtp", "errorOtpReused", "errorBadPassword", "certificate_error", "windows_software_key",
}


def error_response(status: int, detail: str) -> JSONResponse:
    """Формирует единый ответ без значений полей ввода и содержимого запроса."""
    code = {
        400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found",
        409: "conflict", 413: "too_large", 422: "invalid_input", 429: "rate_limit",
        502: "remote_unavailable", 503: "unavailable", 504: "timeout", 507: "storage_unavailable",
    }.get(status, "request_failed")
    if detail in _AUTH_CODES or detail == "already_enrolled":
        code = detail
    return JSONResponse(
        {"detail": detail, "code": code, "params": {}, "retryable": status in {429, 502, 503, 504},
         "operation_id": uuid4().hex},
        status_code=status, headers={"Cache-Control": "no-store"},
    )


async def ipc_error(request: Request, exc: Exception) -> JSONResponse:
    """Исключает из ошибки валидации исходные данные, включая пароль и код."""
    if isinstance(exc, HTTPError):
        return error_response(exc.status_code, exc.detail)
    if isinstance(exc, RequestValidationError):
        return error_response(422, "Invalid request")
    return error_response(500, "Internal error")


def handle_remote_error(error: Exception, *, authenticating: bool = False) -> NoReturn:
    """Скрывает подробности сетевых ошибок и сохраняет коды отказа."""
    if isinstance(error, SessionExpiredError):
        raise HTTPException(401, "Session expired") from None
    if isinstance(error, AuthenticationError):
        detail = str(error)
        if detail == "already_enrolled":
            raise HTTPException(403, detail) from None
        if detail not in _AUTH_CODES:
            detail = "Authentication failed"
        raise HTTPException(401, detail) from None
    if authenticating and isinstance(error, requests.exceptions.SSLError):
        code = "windows_software_key" if str(error) == "windows_software_key" else "certificate_error"
        raise HTTPException(401, code) from None
    if isinstance(error, requests.HTTPError) and error.response is not None:
        raise HTTPException(error.response.status_code, "Request denied") from None
    raise HTTPException(502, "Server unavailable") from None


@contextmanager
def remote_errors() -> Iterator[None]:
    """Сопоставляет ожидаемые исключения транспорта со статусом ответа."""
    try:
        yield
    except (RemoteClientError, requests.RequestException, ValueError) as exc:
        handle_remote_error(exc)
