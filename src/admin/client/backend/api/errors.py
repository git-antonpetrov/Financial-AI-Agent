"""Преобразует ошибки удалённых вызовов в ответы IPC."""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import NoReturn

import requests
from fastapi import HTTPException

from ..remote.errors import AuthenticationError, RemoteClientError, SessionExpiredError


def handle_remote_error(error: Exception) -> NoReturn:
    """Скрывает подробности сетевых ошибок и сохраняет коды отказа."""
    if isinstance(error, SessionExpiredError):
        raise HTTPException(401, "Session expired") from None
    if isinstance(error, AuthenticationError):
        raise HTTPException(401, str(error)) from None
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
