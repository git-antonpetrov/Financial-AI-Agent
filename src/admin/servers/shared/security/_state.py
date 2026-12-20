"""Предоставляет доступ к общему состоянию безопасности без жёсткой связи с app."""

import os
import sys
from typing import Any

from fastapi import HTTPException, status

_FACADE_MODULE = "src.admin.servers.app.security"
_CONFIG_MODULE = "src.admin.servers.app.security.config"


def get_settings() -> Any | None:
    """Возвращает активный объект Settings фасада, если пакет app.security загружен."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, "settings"):
        return facade.settings
    config = sys.modules.get(_CONFIG_MODULE)
    if config is not None and hasattr(config, "settings"):
        return config.settings
    return None


def get_redis_blacklist() -> Any | None:
    """Возвращает актуальный клиент Redis чёрного списка с учётом подмен на фасаде."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, "redis_blacklist"):
        return facade.redis_blacklist
    config = sys.modules.get(_CONFIG_MODULE)
    if config is not None and hasattr(config, "redis_blacklist"):
        return config.redis_blacklist
    return None


def _strict_security_enabled() -> bool:
    """Сообщает, включён ли строгий режим безопасности.

    Возвращает:
        True, если STRICT_SECURITY не задан или равен истине.
    """
    return os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes")


def _redis_unavailable(detail: str, cause: Exception | None = None) -> HTTPException:
    """Собирает отказ, когда Redis не подтвердил отзыв.

    Аргументы:
        detail: Текст ответа клиенту.
        cause: Исходная ошибка Redis.

    Возвращает:
        HTTP 503. Исключение ещё не выброшено.
    """
    error = HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=detail)
    if cause is not None:
        error.__cause__ = cause
    return error
