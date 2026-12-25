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


def has_eof(path: Path) -> bool:
    """Проверяет маркер ``%%EOF`` в хвосте указанного файла.

    Аргументы:
        path: Путь к проверяемому PDF. Для решения о полноте это должен быть
            оригинал, а не восстановленная копия.

    Возвращает:
        True, если последние 1024 байта после обрезки пробелов заканчиваются
        на ``%%EOF``.
    """
    with path.open("rb") as source:
        source.seek(max(0, path.stat().st_size - 1024))
        return source.read().rstrip().endswith(b"%%EOF")


def _syntax_notices(pdf) -> None:
    """Читает предупреждения синтаксиса открытого документа и не превращает их в отказ.

    Вызывает:
        MemoryError: Если проверка синтаксиса исчерпала память.
    """
    try:
        pdf.check_pdf_syntax()
        pdf.get_warnings()
    except MemoryError:
        raise
    except Exception:
        return


def pdf_inventory(path: Path) -> tuple[Size, ...]:
    """Сверяет число и размеры страниц открываемого оригинала.

    Предупреждения синтаксиса pikepdf не отклоняют документ, если файл
    открывается, дерево страниц согласовано и размеры совпадают у движков.
    Обрыв без ``%%EOF``, отказ открытия, недопустимое число страниц и
    расхождение размеров по-прежнему считаются ошибкой реестра.

    Аргументы:
        path: Путь к оригиналу PDF.

    Возвращает:
        Размеры страниц в пунктах после учёта ``user_unit`` и поворота.

    Вызывает:
        ValueError: Если файл оборван, pikepdf не открывает документ,
            число страниц недопустимо или размеры страниц расходятся.
        MemoryError: Если сверка исчерпала память.
    """
    import pikepdf
    import pypdfium2
    from pypdf import PdfReader

    if not has_eof(path):
        raise ValueError("pdf_truncated")
    with pikepdf.open(path, attempt_recovery=False) as pdf:
        count = len(pdf.pages)
        if not 0 < count <= 10000 or count != int(pdf.Root.Pages.Count):
            raise ValueError("pdf_page_count")
        _syntax_notices(pdf)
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
