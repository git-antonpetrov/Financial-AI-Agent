"""Отделяет точку входа spawn от зависимостей HTTP-тестов родительского процесса."""

from contextvars import ContextVar
import time
from typing import Any

_OWNER = ContextVar("owner", default=None)


def execute(client_id: str, message: str, **params: Any) -> dict[str, Any]:
    """Имитирует ошибку после установки контекста клиента или долгую операцию."""
    previous = _OWNER.get()
    _OWNER.set(client_id)
    if message == "wait":
        time.sleep(30)
    if message == "deny":
        raise PermissionError
    return {"status": "answer", "previous": previous, "client": client_id}
