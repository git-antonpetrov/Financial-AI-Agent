"""Сохраняет результат локальной обработки в общем формате документов."""

from collections.abc import Iterable
from pathlib import Path
from tempfile import NamedTemporaryFile

from src.admin.document_processing import Block, Checkpoint, Document, Result, write_artifact


def save_artifact(
    original: Path,
    destination: Path,
    document: Document,
    blocks: Iterable[Block],
    result: Result,
) -> Checkpoint:
    """Записывает блоки потоком и заменяет целевой файл только после проверки и закрытия результата."""
    if destination.exists() and original.samefile(destination):
        raise ValueError("Файл результата совпадает с оригиналом.")

    with original.open("rb") as source:
        temporary = NamedTemporaryFile(mode="wb", dir=destination.parent, delete=False)
        path = Path(temporary.name)
        try:
            with temporary:
                checkpoint = write_artifact(temporary, source, document, blocks, result)
            path.replace(destination)
            return checkpoint
        finally:
            path.unlink(missing_ok=True)
