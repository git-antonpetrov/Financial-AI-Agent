"""Определяет платформу и расположение среды исполнения пакета."""

import os
import sys
from pathlib import Path
from typing import BinaryIO


def target(system: str, machine: str) -> str:
    """Сохраняет имена платформ из подписанных манифестов."""
    name = {"Windows": "windows", "Linux": "linux", "Darwin": "macos"}.get(system, "unknown")
    arch = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(machine.lower(), "unknown")
    return f"{name}-{arch}"


def interpreter(platform: str) -> str:
    """Выбирает интерпретатор внутри пакета без поиска в PATH."""
    if platform in {"windows-x64", "windows-arm64"}:
        return "runtime/python.exe"
    if platform in {"macos-x64", "macos-arm64", "linux-x64", "linux-arm64"}:
        return "runtime/bin/python3"
    raise ValueError(f"Нет обработчика для {platform}")


def bundled(platform: str) -> tuple[Path, Path]:
    """Разрешает прямую загрузку весов только для готового комплекта."""
    if not getattr(sys, "frozen", False) or platform != "windows-x64":
        raise ValueError(f"Нужна сборка клиента с локальным обработчиком для {platform}")
    return Path(sys.executable).parent / "processor", Path(sys._MEIPASS) / "processor.json"


def lock(stream: BinaryIO) -> None:
    """Занимает файл до закрытия дескриптора без ожидания другой установки."""
    stream.seek(0)
    if os.name == "nt":
        import msvcrt

        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
