"""Настраивает идентификатор процесса и блокировки Windows."""

from typing import BinaryIO


def set_app_id(app_id: str) -> None:
    """Привязывает локальный процесс к идентификатору клиентского приложения Windows."""
    import ctypes

    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(ctypes.c_wchar_p(app_id))


def lock(stream: BinaryIO, wait: bool) -> None:
    """Блокирует первый байт файла до закрытия дескриптора."""
    import msvcrt

    stream.seek(0)
    try:
        msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK if wait else msvcrt.LK_NBLCK, 1)
    except PermissionError as exc:
        raise BlockingIOError("Ресурс занят") from exc
