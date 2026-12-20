"""Предоставляет доступ к общему состоянию безопасности без жёсткой связи с app."""

import os
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from fastapi import HTTPException

_settings: Any | None = None
_redis_provider: Callable[[], Any | None] | None = None


def configure_security(settings: Any, redis_provider: Callable[[], Any | None]) -> None:
    """Подключает настройки и поставщика Redis при инициализации административного API."""
    global _settings, _redis_provider
    _settings = settings
    _redis_provider = redis_provider


def get_settings() -> Any | None:
    """Возвращает настройки административного API, если сервис их зарегистрировал."""
    return _settings


def get_redis_blacklist() -> Any | None:
    """Возвращает действующий клиент отзыва административного API."""
    return _redis_provider() if _redis_provider is not None else None


def _strict_security_enabled() -> bool:
    """Сообщает, включён ли строгий режим безопасности.

    Возвращает:
        True, если STRICT_SECURITY не задан или равен истине.
    """
    return os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes")


def _redis_unavailable(detail: str, cause: Exception | None = None) -> "HTTPException":
    """Собирает отказ, когда Redis не подтвердил отзыв.

    Аргументы:
        detail: Текст ответа клиенту.
        cause: Исходная ошибка Redis.

    Возвращает:
        HTTP 503. Исключение ещё не выброшено.
    """
    from fastapi import HTTPException, status

    error = HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=detail)
    if cause is not None:
        error.__cause__ = cause
    return error
