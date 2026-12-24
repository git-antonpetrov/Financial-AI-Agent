"""Сверяет реестр готового PDF с неизменяемым оригиналом перед публикацией."""

from base64 import b64encode
from contextlib import closing
from io import BytesIO
import json
import math
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, BinaryIO

if TYPE_CHECKING:
    from src.admin.document_processing import Document, Result


def _inspect(path: str) -> None:
    """Проверяет число и размеры страниц в процессе с ограниченным окружением."""
    if sys.platform == "linux":
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (1024 << 20, 1024 << 20))

    import pypdfium2

    expected = json.load(sys.stdin)
    with closing(pypdfium2.PdfDocument(path)) as pdf:
        if len(pdf) != len(expected):
            raise ValueError("Число страниц отличается от оригинала.")
        for index, (width, height, blank) in enumerate(expected):
            size = pdf.get_page_size(index)
            if not all(math.isfinite(n) and 0 < n <= 14400 for n in size):
                raise ValueError("Недопустимый размер страницы.")
            if abs(width - size[0]) > 0.5 or abs(height - size[1]) > 0.5:
                raise ValueError("Размер страницы отличается от оригинала.")
            if blank:
                with closing(pdf[index]) as page:
                    with closing(
                        page.render(scale=min(2, 1600 / max(size)), grayscale=True, draw_annots=True)
                    ) as bitmap:
                        pixels = bytes(bitmap.buffer)
                        if pixels.count(b"\xff") != len(pixels):
                            raise ValueError("Страница с содержимым помечена как пустая.")


def _render(path: str) -> None:
    """Вырезает фрагменты в координатах PDF и ограничивает объём ответа."""
    if sys.platform == "linux":
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (1024 << 20, 1024 << 20))

    import pypdfium2

    remaining = 4 << 20
    images = {}
    with closing(pypdfium2.PdfDocument(path)) as pdf:
        for key, (number, left, top, right, bottom) in json.load(sys.stdin).items():
            with closing(pdf[number - 1]) as page:
                width, height = page.get_size()
                crop = (max(0, left - 6), max(0, height - bottom - 6), max(0, width - right - 6), max(0, top - 6))
                scale = min(3, 960 / (right - left + 12), 320 / (bottom - top + 12))
                # Показывает тот же слой страницы, который поступает на OCR.
                with closing(page.render(scale=scale, crop=crop, grayscale=True, draw_annots=False)) as bitmap:
                    buffer = BytesIO()
                    bitmap.to_pil().save(buffer, format="PNG")
                    image = b64encode(buffer.getvalue()).decode("ascii")
                    if len(image) > remaining:
                        break
                    remaining -= len(image)
                    images[key] = image
    json.dump(images, sys.stdout)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[2] == "preview":
        _render(sys.argv[1])
    else:
        _inspect(sys.argv[1])
    sys.exit(0)


def verify_pdf(
    original: BinaryIO,
    document: "Document",
    result: "Result",
    populated: set[int],
    *,
    allow_review: bool = False,
    gap_pages: set[int] | None = None,
) -> None:
    """Блокирует неполные результаты независимо от заявленного успешного статуса.

    Цифровой PDF без каскада принимается при ``pdf_validation=completed``,
    открываемом оригинале, страницах на месте и тексте. Коды ``pdf_syntax``,
    ``pdf_page_count_unverified``, ``pdf_repaired`` и ``qpdf_repaired``
    публикацию не блокируют. Предупреждение ``pdf_incomplete`` первого прохода
    не блокирует публикацию, если стадии ``paddle``, ``deepseek`` и ``qwen``
    завершены: каскад уже восстановил текст страниц. Обрыв оригинала, пустой
    реестр, незавершённые стадии, пустая непустая страница и
    ``ocr_required``/``ocr_failed`` по-прежнему отклоняются.
    """
    original.seek(0)
    signature = original.read(5)
    original.seek(0)
    if document.actual_format != "pdf":
        if signature == b"%PDF-" or document.filename.lower().endswith(".pdf"):
            raise ValueError("PDF передан под другим форматом.")
        return
    original.seek(0, 2)
    original.seek(max(0, original.tell() - 1024))
    if not original.read().rstrip().endswith(b"%%EOF"):
        raise ValueError("PDF оборван.")
    original.seek(0)
    stages = {stage.name: stage.status for stage in result.stages}
    warnings = set(document.warnings).union(result.warnings)
    for stage in result.stages:
        warnings.update(stage.warnings)
    invalid_stage = any(status not in {"completed", "skipped"} for status in stages.values())
    cascade_completed = all(stages.get(name) == "completed" for name in ("paddle", "deepseek", "qwen"))
    blocking_warnings = {"ocr_required", "ocr_failed"}
    if not cascade_completed:
        blocking_warnings.add("pdf_incomplete")
    diagnostic_warnings = {"pdf_syntax", "pdf_page_count_unverified", "pdf_repaired", "qpdf_repaired"}
    reported = warnings - diagnostic_warnings
    if (
        signature != b"%PDF-"
        or not populated
        or not 1 <= len(document.pages) <= 10_000
        or stages.get("pdf_validation") != "completed"
        or invalid_stage
        or blocking_warnings.intersection(reported)
    ):
        raise ValueError("Полнота PDF не подтверждена.")
    expected = []
    ocr_allowed = {"completed", "skipped"}
    retry_blocking = {"ocr_failed"}
    for page in document.pages:
        blank = page.content_type == "blank"
        gap = bool(gap_pages and page.number in gap_pages)
        blocking_areas = bool(page.problem_areas)
        if (
            page.content_type in {"unreadable", "ambiguous"}
            or blocking_areas
            or (page.number in populated) == blank
            or (blank and (page.method != "none" or page.coverage != 1))
            or (page.method in {"ocr", "mixed"} and stages.get("ocr") not in ocr_allowed)
            or (page.method in {"ocr", "mixed"} and page.coverage <= 0 and not gap)
            or any(retry.warning in retry_blocking for retry in page.retries)
            or (
                page.content_type in {"scanned", "outlined_text", "broken_text_layer"}
                and page.method not in {"ocr", "mixed"}
            )
            or (not blank and (page.method == "none" or page.coverage <= 0))
        ):
            raise ValueError(f"Неполная страница PDF №{page.number}.")
        expected.append((page.width, page.height, blank))
    _run_pdf(original, expected)


def _run_pdf(original: BinaryIO, payload: list | dict, *, preview: bool = False) -> bytes:
    """Изолирует разбор оригинала в отдельном процессе с ограничением времени."""
    original.seek(0)
    with TemporaryDirectory() as directory:
        path = Path(directory) / "original.pdf"
        with path.open("wb") as output:
            for data in iter(lambda: original.read(1 << 20), b""):
                if output.tell() + len(data) > 256 << 20:
                    raise ValueError("Превышен размер оригинала PDF.")
                output.write(data)
        original.seek(0)
        try:
            command = [sys.executable, "-P", str(Path(__file__).resolve()), str(path)]
            if preview:
                command.append("preview")
            return subprocess.run(
                command,
                env={k: os.environ[k] for k in ("SYSTEMROOT", "PATH", "PYTHONPATH", "TMP", "TEMP") if k in os.environ},
                input=json.dumps(payload).encode(),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=15 if preview else 60,
                check=True,
            ).stdout
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            raise ValueError("Реестр страниц PDF не подтверждён по оригиналу.") from exc


def review_previews(original: BinaryIO, regions: dict) -> dict[str, str]:
    """Возвращает миниатюры без блокировки карточки при ошибке рендера."""
    try:
        return json.loads(_run_pdf(original, regions, preview=True))
    except (ValueError, OSError):
        return {}
