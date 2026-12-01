"""Сериализует вызовы одного потока файловой БД SQLite между процессами."""

from collections.abc import Iterator
from contextlib import contextmanager
from errno import EACCES, EAGAIN, EDEADLK
import hashlib
import os
from pathlib import Path
import stat
import time

if os.name == "nt":
    import msvcrt
else:
    import fcntl


@contextmanager
def lock_sqlite_thread(db_path: Path, thread_id: str) -> Iterator[None]:
    """Удерживает блокировку ОС для пары файловой БД и потока до закрытия дескриптора.

    Аргументы:
        db_path: Путь к файлу SQLite.
        thread_id: Идентификатор потока выполнения графа.

    Возвращает:
        Контекстный менеджер, освобождающий блокировку при выходе.

    Вызывает:
        PermissionError: Каталог или файл блокировок является символической ссылкой либо невалидным объектом.
        ValueError: Блокировка потока занята другим вызовом дольше допустимого ожидания.
    """
    directory = db_path.with_name(f"{db_path.name}.runtime-locks")
    directory.mkdir(mode=0o700, exist_ok=True)
    if directory.is_symlink() or not directory.is_dir():
        raise PermissionError("Каталог блокировок SQLite должен быть обычным каталогом.")
    if os.name == "posix":
        directory.chmod(0o700)

    digest = hashlib.sha256(thread_id.encode("utf-8")).hexdigest()
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    lock_path = directory / f"{digest}.lock"
    if lock_path.is_symlink():
        raise PermissionError("Файл блокировки SQLite должен быть обычным файлом.")
    fd = os.open(lock_path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PermissionError("Файл блокировки SQLite должен быть обычным файлом.")
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        _wait_for_lock(fd)
        yield
    finally:
        os.close(fd)


def _wait_for_lock(fd: int) -> None:
    """Ожидает освобождения потока ограниченное время на Windows и POSIX."""
    deadline = time.monotonic() + 30.0
    while True:
        try:
            if os.name == "nt":
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except OSError as error:
            if error.errno not in (EACCES, EAGAIN, EDEADLK):
                raise
            if time.monotonic() >= deadline:
                raise ValueError("Поток SQLite занят другим вызовом. Повтори запрос позже.") from None
            time.sleep(0.05)
