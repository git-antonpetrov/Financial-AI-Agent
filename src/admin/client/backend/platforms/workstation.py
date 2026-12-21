"""Выбирает системные операции рабочей станции без прямых импортов ОС в общих модулях."""

from contextlib import AbstractContextManager
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, BinaryIO


def set_app_id(app_id: str) -> None:
    """Назначает идентификатор приложения для группировки окон на поддерживаемой ОС."""
    if sys.platform != "win32" or not app_id:
        return
    from .windows.workstation import set_app_id as windows_set_app_id

    windows_set_app_id(app_id)


def lock_file(stream: BinaryIO, wait: bool = False) -> None:
    """Блокирует открытый файл настроек средствами текущей ОС."""
    if os.name == "nt":
        from .windows.workstation import lock

        lock(stream, wait)
        return
    import fcntl

    fcntl.flock(stream, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))


def hardware(system: str) -> tuple[str, list[str], str]:
    """Читает модель процессора, набор команд и видеоадаптер для указанной ОС."""
    if system == "Windows":
        from .windows.hardware import hardware as platform_hardware

        return platform_hardware()
    if system == "Darwin":
        from .macos.hardware import hardware as platform_hardware

        return platform_hardware()
    if system == "Linux":
        from .linux.hardware import hardware as platform_hardware

        return platform_hardware()
    return "", [], ""


def child_process(
    command: list[str],
    cwd: Path | None,
    env: dict[str, str],
    reservations: tuple[int, ...],
) -> AbstractContextManager[subprocess.Popen[Any]]:
    """Создаёт дочерний процесс с изоляцией дерева потомков для текущей ОС."""
    if os.name == "nt":
        from .windows.processor import child_process as platform_child_process
    else:
        from .posix_processor import child_process as platform_child_process
    return platform_child_process(command, cwd, env, reservations)
