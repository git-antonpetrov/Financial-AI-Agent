"""Передаёт только фиксированные коды этапов из изолированного процесса парсера."""

from pathlib import Path
from typing import Literal


_path: Path | None = None
_seen: set[str] = set()


def start(path: Path) -> None:
    """Назначает файл текущему одноразовому процессу извлечения."""
    global _path
    _path = path
    _seen.clear()


def mark(stage: Literal["ocr", "structure", "tables"]) -> None:
    """Сообщает о первом фактическом выполнении этапа для документа."""
    if _path is not None and stage not in _seen:
        with _path.open("ab") as stream:
            stream.write(stage.encode("ascii") + b"\n")
        _seen.add(stage)
