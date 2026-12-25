"""Читает артефакт извлечения и записывает результат постраничного каскада."""

from pathlib import Path

from ..artifacts.jsonl import read_artifact, write_artifact
from ..contracts import Block
from .runner import apply


def run_cascade(
    source: Path,
    output: Path,
    previous: Path,
    models: Path,
    timeout: float = 600,
    ocr_dir: Path | None = None,
    checkpoint_dir: Path | None = None,
) -> None:
    """Проверяет вход и сохраняет итоговый текст страниц.

    Аргументы:
        source: Снимок оригинала.
        output: Новый файл итогового JSONL.
        previous: Артефакт извлечения без OCR первого прохода.
        models: Каталог весов DeepSeek-OCR-2 и Qwen.
        timeout: Предел ожидания одной модели в секундах.
        ocr_dir: Каталог моделей PaddleOCR. Нужен только если каскад
            действительно запускается.
        checkpoint_dir: Каталог постраничных контрольных точек каскада.
    """
    blocks: list[Block] = []
    with previous.open("rb") as artifact, source.open("rb") as original:
        header, result, _ = read_artifact(artifact, original, blocks.append)
    header, blocks, result = apply(
        source,
        header,
        blocks,
        result,
        models,
        timeout,
        ocr_dir,
        checkpoint_dir=checkpoint_dir or output.parent,
    )
    with source.open("rb") as original, output.open("xb") as stream:
        write_artifact(stream, original, header, blocks, result)
