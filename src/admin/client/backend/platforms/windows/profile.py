"""Хранит состояние регистрации в профиле Windows."""

import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from ...security.credentials import EnrollmentError


def state_path() -> Path:
    """Возвращает путь состояния регистрации в локальном профиле Windows."""
    profile = os.environ.get("LOCALAPPDATA")
    if sys.platform != "win32" or not profile:
        raise EnrollmentError("Регистрация сертификата доступна только в профиле Windows.")
    return Path(profile) / "FinancialAgent" / "enrollment" / "state.json"


@contextmanager
def mutation_lock(path: Path) -> Iterator[None]:
    """Блокирует запись профиля между процессами."""
    import msvcrt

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
