"""Изолирует оригиналы документов до завершения передачи."""

import re
import time
from contextlib import suppress
from pathlib import Path, PureWindowsPath
from tempfile import gettempdir
from typing import Protocol
from uuid import uuid4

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
    """Возвращает каталог загрузок текущего пользователя."""
    return Path(gettempdir()) / "financial_ai_admin_uploads"


def cleanup() -> None:
    """Удаляет оставшиеся после сбоя файлы старше суток."""
    root = _root()
    cutoff = time.time() - 86400
    if not root.is_dir():
        return
    with suppress(OSError):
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
    """Сохраняет не более 100 МиБ в отдельном каталоге с идентификатором задания."""
    path = _root() / (job_id or str(uuid4())) / _safe_name(file.filename)
    path.parent.mkdir(mode=0o700, parents=True)
    try:
        with path.open("xb") as buffer:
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
