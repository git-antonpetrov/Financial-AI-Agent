"""Сохраняет состояние регистрации и блокирует одновременные изменения."""

import json
import os
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

_LOCK = threading.RLock()


class EnrollmentError(RuntimeError):
    """Сообщает безопасную для интерфейса ошибку регистрации."""


@dataclass(frozen=True, slots=True)
class WindowsIdentity:
    """Хранит отпечаток удостоверения, его открытый сертификат и доверенный корень."""

    thumbprint: str
    certificate_pem: str
    ca_pem: str
    expires_at: str


def _state_path() -> Path:
    """Возвращает путь состояния регистрации в локальном профиле Windows."""
    profile = os.environ.get("LOCALAPPDATA")
    if sys.platform != "win32" or not profile:
        raise EnrollmentError("Регистрация сертификата доступна только в профиле Windows.")
    return Path(profile) / "FinancialAgent" / "enrollment" / "state.json"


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
    path = _state_path()
    if sys.platform != "win32":
        raise EnrollmentError("Регистрация сертификата доступна только в профиле Windows.")
    import msvcrt

    with _LOCK:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with (path.parent / "state.lock").open("a+b") as lock:
                lock.seek(0)
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                except OSError as exc:
                    raise EnrollmentError("Другая копия приложения выполняет регистрацию устройства.") from exc
                try:
                    yield
                finally:
                    lock.seek(0)
                    msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError as exc:
            raise EnrollmentError("Не удалось открыть локальное состояние для регистрации.") from exc
