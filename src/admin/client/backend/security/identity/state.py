"""Сохраняет состояние регистрации и блокирует одновременные изменения."""

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from ...platforms import security as platform
from ..credentials import EnrollmentError, WindowsIdentity

__all__ = ["EnrollmentError", "WindowsIdentity"]

_LOCK = threading.RLock()


def _state_path() -> Path:
    """Определяет путь состояния регистрации."""
    return platform.profile().state_path()


def _read_state() -> dict[str, Any]:
    """Возвращает состояние или останавливает работу при повреждении файла."""
    path = _state_path()
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise EnrollmentError("Не удалось прочитать локальное состояние регистрации.") from exc
    if not isinstance(state, dict) or any(
        state.get(key) is not None and not isinstance(state[key], dict) for key in ("active", "pending", "renewal")
    ):
        raise EnrollmentError("Некорректное локальное состояние регистрации.")
    return state


def _write_state(state: dict[str, Any]) -> None:
    """Атомарно сохраняет состояние без закрытого ключа."""
    path = _state_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=path.parent) as temp:
            replacement = Path(temp) / "state.json"
            replacement.write_text(json.dumps(state), encoding="utf-8")
            replacement.replace(path)
    except OSError as exc:
        raise EnrollmentError("Не удалось сохранить регистрацию устройства.") from exc


@contextmanager
def _mutation_lock() -> Iterator[None]:
    """Удерживает блокировку записи до возврата из Windows и сохранения состояния."""
    with _LOCK, platform.profile().mutation_lock(_state_path()):
        yield
