"""Сверяет реестр готового PDF с неизменяемым оригиналом перед публикацией."""

from contextlib import closing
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


if __name__ == "__main__":
    _inspect(sys.argv[1])
    sys.exit(0)


def verify_pdf(original: BinaryIO, document: "Document", result: "Result", populated: set[int]) -> None:
    """Блокирует неполные результаты независимо от заявленного успешного статуса."""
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
    if (
        signature != b"%PDF-"
        or not populated
        or not 1 <= len(document.pages) <= 10_000
        or stages.get("pdf_validation") != "completed"
        or any(status not in {"completed", "skipped"} for status in stages.values())
        or {"ocr_required", "pdf_incomplete", "ocr_failed", "ocr_uncertain"}.intersection(warnings)
    ):
        raise ValueError("Полнота PDF не подтверждена.")
    expected = []
    for page in document.pages:
        blank = page.content_type == "blank"
        if (
            page.content_type in {"unreadable", "ambiguous"}
            or page.problem_areas
            or (page.number in populated) == blank
            or (blank and (page.method != "none" or page.coverage != 1))
            or (page.method in {"ocr", "mixed"} and (stages.get("ocr") != "completed" or page.coverage != 1))
            or any(retry.warning in {"ocr_failed", "ocr_uncertain"} for retry in page.retries)
            or (
                page.content_type in {"scanned", "outlined_text", "broken_text_layer"}
                and page.method not in {"ocr", "mixed"}
            )
            or (not blank and (page.method == "none" or page.coverage <= 0))
        ):
            raise ValueError(f"Неполная страница PDF №{page.number}.")
        expected.append((page.width, page.height, blank))
    with TemporaryDirectory() as directory:
        path = Path(directory) / "original.pdf"
        with path.open("wb") as output:
            for data in iter(lambda: original.read(1 << 20), b""):
                if output.tell() + len(data) > 256 << 20:
                    raise ValueError("Превышен размер оригинала PDF.")
                output.write(data)
        original.seek(0)
        try:
            subprocess.run(
                [sys.executable, "-P", str(Path(__file__).resolve()), str(path)],
                env={k: os.environ[k] for k in ("SYSTEMROOT", "PATH", "PYTHONPATH", "TMP", "TEMP") if k in os.environ},
                input=json.dumps(expected).encode(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=60,
                check=True,
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            raise ValueError("Реестр страниц PDF не подтверждён по оригиналу.") from exc
