"""Передаёт только фиксированные коды этапов из изолированного процесса парсера."""

from pathlib import Path
from typing import Literal

_path: Path | None = None
_seen: set[str] = set()
_REPEATABLE = frozenset({"paddle", "deepseek", "qwen"})
ProgressStage = Literal["validation", "paddle", "deepseek", "qwen", "ocr", "structure", "tables"]


def start(path: Path) -> None:
    """Назначает файл текущему одноразовому процессу извлечения."""
    global _path
    _path = path
    _seen.clear()


def mark(stage: ProgressStage) -> None:
    """Сообщает о фактическом старте этапа.

    Стадии каскада можно отмечать повторно на каждой странице. Остальные коды
    пишутся один раз за процесс.
    """
    if _path is None:
        return
    if stage not in _REPEATABLE and stage in _seen:
        return
    with _path.open("ab") as stream:
        stream.write(stage.encode("ascii") + b"\n")
    if stage not in _REPEATABLE:
        _seen.add(stage)
