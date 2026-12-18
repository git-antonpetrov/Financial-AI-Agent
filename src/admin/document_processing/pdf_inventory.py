"""Сверяет реестр PDF независимыми движками до выдачи результата."""

from contextlib import closing
from math import isfinite
from pathlib import Path

Size = tuple[float, float]


def check_size(size: Size) -> None:
    """Не передаёт неограниченный холст рендереру."""
    if not all(isfinite(x) and 0 < x <= 14400 for x in size):
        raise ValueError("pdf_invalid_size")


def matches(first: Size, second: Size) -> bool:
    """Допускает округление координат до половины пункта."""
    return all(abs(a - b) <= 0.5 for a, b in zip(first, second, strict=True))


def pdf_inventory(path: Path) -> tuple[Size, ...]:
    """Требует согласия дерева страниц, размеров и физической структуры оригинала."""
    import pikepdf
    import pypdfium2
    from pypdf import PdfReader

    with path.open("rb") as source:
        source.seek(max(0, path.stat().st_size - 1024))
        if not source.read().rstrip().endswith(b"%%EOF"):
            raise ValueError("pdf_truncated")
    with pikepdf.open(path, attempt_recovery=False) as pdf:
        count = len(pdf.pages)
        if not 0 < count <= 10000 or count != int(pdf.Root.Pages.Count):
            raise ValueError("pdf_page_count")
        if pdf.check_pdf_syntax() or pdf.get_warnings():
            raise ValueError("pdf_syntax")
    with path.open("rb") as source, closing(pypdfium2.PdfDocument(path)) as engine:
        reader = PdfReader(source, strict=True)
        if len(engine) != count or len(reader.pages) != count:
            raise ValueError("pdf_page_count")
        sizes = []
        for i, page in enumerate(reader.pages):
            rect = page.cropbox
            size = (float(rect.width) * page.user_unit, float(rect.height) * page.user_unit)
            if page.rotation % 180:
                size = size[::-1]
            check_size(size)
            if not matches(size, engine.get_page_size(i)):
                raise ValueError("pdf_page_size")
            sizes.append(size)
        return tuple(sizes)
