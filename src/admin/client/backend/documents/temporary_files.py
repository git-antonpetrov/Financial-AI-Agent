"""Изолирует оригиналы документов до завершения передачи."""

import os
import re
import time
from contextlib import suppress
from pathlib import Path, PureWindowsPath
from typing import Protocol
from uuid import uuid4

from src.admin.document_processing.correction.runner import private_path

from ..workstation.settings import root_path

MAX_BYTES = 100 * 1024 * 1024


class Source(Protocol):
    """Предоставляет имя и последовательное чтение входного файла."""

    filename: str | None

    async def read(self, size: int) -> bytes:
        """Читает очередную часть файла."""
        ...


class SizeExceeded(ValueError):
    """Сообщает о превышении ограничения на размер документа."""


def _root() -> Path:
    """Возвращает приватный каталог временных загрузок рабочей станции."""
    return root_path() / "temp_uploads"


def cleanup() -> None:
    """Удаляет оставшиеся после сбоя файлы старше суток."""
    root = _root()
    cutoff = time.time() - 86400
    if not root.exists():
        return
    with suppress(OSError, ValueError):
        private_path(root, directory=True)
        for folder in root.iterdir():
            with suppress(OSError):
                if not re.fullmatch(r"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}", folder.name):
                    continue
                if folder.resolve() != root.resolve() / folder.name or folder.stat().st_mtime >= cutoff:
                    continue
                for entry in folder.iterdir():
                    if entry.is_file():
                        entry.unlink()
                folder.rmdir()


def remove(path: Path) -> None:
    """Освобождает каталог одного задания."""
    with suppress(OSError):
        path.unlink(missing_ok=True)
        path.parent.rmdir()


def _safe_name(filename: str | None) -> str:
    """Удаляет путь и обезвреживает зарезервированные имена Windows."""
    name = PureWindowsPath(filename or "uploaded_file").name
    extension = PureWindowsPath(name).suffix
    stem = re.sub(r"[^\w .()-]", "_", name.removesuffix(extension)).strip(". ") or "file"
    suffix = re.sub(r"[^a-zA-Z0-9_.-]", "_", extension).rstrip("._")[:16]
    name = (stem.encode("utf-8")[:120].decode("utf-8", errors="ignore").rstrip(". ") or "file") + suffix
    return "_" + name if PureWindowsPath(name).is_reserved() else name


async def save(file: Source, job_id: str | None = None) -> Path:
    """Сохраняет не более 100 МиБ в приватном каталоге с идентификатором задания."""
    root = _root()
    private_path(root, directory=True)
    path = root / (job_id or str(uuid4())) / _safe_name(file.filename)
    path.parent.mkdir(mode=0o700, parents=False)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        private_path(path.parent, directory=True)
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "wb") as buffer:
            while chunk := await file.read(5 * 1024 * 1024):
                if buffer.tell() + len(chunk) > MAX_BYTES:
                    raise SizeExceeded
                buffer.write(chunk)
            if buffer.tell() == 0:
                raise ValueError("Пустой файл")
        return path
    except BaseException:
        remove(path)
        raise
