"""Извлекает цифровое содержимое PDF и адреса кадров для дальнейшего OCR."""

from collections.abc import Iterable, Iterator
from contextlib import ExitStack, closing
from mmap import ACCESS_READ, mmap
from pathlib import Path
import re
from tempfile import TemporaryDirectory, TemporaryFile
from typing import BinaryIO
import warnings

from .contracts import Block
from .pdf import Page
from .tables import Cell, Table

_MAX_PAGES = 10_000
_MAX_PIXELS = 50_000_000
_Output = tuple[tuple[Page, ...], Iterable[Block], tuple[str, ...]]


class _Rejected(ValueError):
    """Запрещает обход ограничений через другой парсер."""


def _count(number: int) -> None:
    if not 1 <= number <= _MAX_PAGES:
        raise _Rejected("Число страниц вне допустимого диапазона.")


def _raster(path: Path, fmt: str) -> _Output:
    """Декодирует кадры по одному, сохраняя номера в исходном контейнере."""
    from PIL import Image

    pages = []
    with warnings.catch_warnings(), Image.open(path, formats=[fmt.upper()]) as image:
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        while True:
            number = len(pages) + 1
            _count(number)
            width, height = image.size
            if width * height > _MAX_PIXELS:
                raise _Rejected("Кадр превышает предел в 50 мегапикселей.")
            if fmt == "bmp":
                # OpenCV читает растровую матрицу после проверки размеров заголовка Pillow.
                import cv2
                import numpy as np

                with path.open("rb") as stream, mmap(stream.fileno(), 0, access=ACCESS_READ) as data:
                    bitmap = cv2.imdecode(np.frombuffer(data, dtype=np.uint8), cv2.IMREAD_GRAYSCALE)
                if bitmap is None or bitmap.shape != (height, width):
                    raise ValueError("Не удалось декодировать BMP.")
            else:
                image.load()
            orientation = {3: 180, 6: 90, 8: 270}.get(image.getexif().get(274), 0)
            dpi = image.info.get("dpi", (72, 72))
            pages.append(
                Page(
                    number=number,
                    width=width * 72 / (dpi[0] or 72),
                    height=height * 72 / (dpi[1] or 72),
                    orientation=orientation,
                    content_type="image_only",
                    method="none",
                    coverage=0,
                )
            )
            try:
                image.seek(number)
            except EOFError:
                break

    blocks = (
        Block(
            block_id=f"frame-{page.number}",
            reading_order=page.number - 1,
            block_type="image",
            page_number=page.number,
            source_address=f"frame:{page.number - 1}",
            raw_text="[изображение]",
            quality_flags=("ocr_required",),
        )
        for page in pages
    )
    return tuple(pages), blocks, ("ocr_required",)


def _tables(page) -> Iterator[tuple]:
    """Возвращает сетки с исходными координатами без повторного вывода их текста."""
    for found in page.find_tables():
        rows = found.extract()
        if not rows or not rows[0]:
            continue
        if len(rows) * len(rows[0]) > 100_000:
            raise _Rejected("Слишком большая таблица PDF.")
        cells = tuple(
            Cell(row=i, column=j, text=text or "") for i, row in enumerate(rows) for j, text in enumerate(row)
        )
        table = Table(rows=len(rows), columns=len(rows[0]), cells=cells)
        yield found.bbox, table, "\n".join("\t".join(text or "" for text in row) for row in rows)


def _text_kind(text: str, size: float, normal: float) -> str:
    """Размечает явные признаки структуры, сохраняя исходный текст."""
    if re.match(r"^(?:рис(?:унок|\.)|таблица|график|figure)\s*\d", text, re.I):
        return "caption"
    if re.match(r"^(?:[•●▪–-]|\d+[.)]|[а-яa-z]\))\s+", text, re.I):
        return "list_item"
    if size < normal * 0.85 and re.match(r"^(?:[*¹²³]|\d+)", text):
        return "footnote"
    if size > normal * 1.2:
        return "heading"
    return "text"


def _native(page, grids: list) -> Iterator[tuple]:
    """Обходит текст, изображения и аннотации без запуска действий и переходов по URI."""
    import pymupdf

    data = page.get_text("dict", flags=pymupdf.TEXTFLAGS_DICT & ~pymupdf.TEXT_PRESERVE_IMAGES)
    sizes: dict[float, int] = {}
    for block in data["blocks"]:
        for line in block.get("lines", []):
            for span in line["spans"]:
                size = span["size"]
                sizes[size] = sizes.get(size, 0) + len(span["text"])
    normal = max(sizes, key=sizes.get, default=12)
    for block in data["blocks"]:
        for line in block.get("lines", []):
            x, y, right, bottom = line["bbox"]
            if any(a <= (x + right) / 2 <= c and b <= (y + bottom) / 2 <= d for (a, b, c, d), _, _ in grids):
                continue
            text = "".join(span["text"] for span in line["spans"]).strip()
            if text:
                kind = _text_kind(text, max(span["size"] for span in line["spans"]), normal)
                yield y, x, kind, text, None, f"line:{block['number']}:{x}:{y}"
    for rect, table, text in grids:
        yield rect[1], rect[0], "table", text, table, f"grid:{rect[0]}:{rect[1]}"
    for info in page.get_image_info():
        rect = info["bbox"]
        yield rect[1], rect[0], "image", "[изображение]", None, f"image:{info['number']}"
    for index, link in enumerate(page.get_links()):
        target = link.get("uri")
        if not target and link.get("page", -1) >= 0:
            target = f"#page={link['page'] + 1}"
        if target:
            rect = link["from"]
            yield rect.y1, rect.x0, "text", target, None, f"link:{index}"


def _write(spool: BinaryIO, entry: Block) -> None:
    """Ограничивает временную копию до передачи блоков в общий конвейер."""
    data = entry.model_dump_json().encode() + b"\n"
    if len(data) > 16 << 20 or spool.tell() + len(data) > 512 << 20 or entry.reading_order >= 500000:
        raise _Rejected("Превышен лимит блоков PDF.")
    spool.write(data)


def _pdf(path: Path, spool: BinaryIO) -> tuple[list[Page], list[str]]:
    """Записывает блоки во временный поток, чтобы заголовок предшествовал страницам."""
    import pdfplumber
    import pymupdf

    pages, notices = [], []
    order = 0
    with pymupdf.open(path, filetype="pdf") as pdf:
        if pdf.needs_pass:
            raise _Rejected("PDF защищён паролем.")
        _count(len(pdf))
        if pdf.is_repaired:
            notices.append("pdf_repaired")
        try:
            layout = pdfplumber.open(path)
        except MemoryError:
            raise
        except Exception:
            layout = None
            notices.append("pdf_tables_unavailable")
        try:
            for number, page in enumerate(pdf, 1):
                grids = []
                if page.rotation:
                    notices.append(f"pdf_tables_unavailable:{number}")
                elif layout:
                    try:
                        with closing(layout.pages[number - 1]) as sheet:
                            grids = list(_tables(sheet))
                    except (_Rejected, MemoryError):
                        raise
                    except Exception:
                        notices.append(f"pdf_tables_unavailable:{number}")
                items = sorted(_native(page, grids), key=lambda item: item[:2])
                text = any(item[2] != "image" and not item[5].startswith("link:") for item in items)
                image = any(item[2] == "image" for item in items)
                if not text or image:
                    notices.append("ocr_required")
                pages.append(
                    Page(
                        number=number,
                        width=page.rect.width,
                        height=page.rect.height,
                        orientation=page.rotation,
                        content_type=("mixed" if image else "digital")
                        if text
                        else ("image_only" if image else "ambiguous"),
                        method="native" if text else "none",
                        coverage=1 if text else 0,
                    )
                )
                for _, _, kind, raw, table, address in items:
                    entry = Block(
                        block_id=f"pdf-{order}",
                        reading_order=order,
                        page_number=number,
                        source_address=f"page:{number}/{address}",
                        block_type=kind,
                        raw_text=raw,
                        table=table,
                    )
                    _write(spool, entry)
                    order += 1
        finally:
            if layout:
                layout.close()
    return pages, notices


def _alternative(path: Path, spool: BinaryIO, engine: str) -> tuple[list[Page], list[str]]:
    """Сохраняет цифровой текст при отказе основного движка, отмечая потерю разметки."""
    pages, notices = [], [f"pdf_text_only:{engine}"]
    with ExitStack() as stack:
        if engine == "pdfium":
            import pypdfium2

            pdf = stack.enter_context(closing(pypdfium2.PdfDocument(path)))
        else:
            from pypdf import PdfReader

            reader = PdfReader(stack.enter_context(path.open("rb")))
            if reader.is_encrypted:
                raise _Rejected("PDF защищён паролем.")
            pdf = reader.pages
        _count(len(pdf))
        order = 0
        for index in range(len(pdf)):
            if engine == "pdfium":
                with closing(pdf[index]) as page, closing(page.get_textpage()) as layer:
                    width, height = page.get_size()
                    text = layer.get_text_bounded()
            else:
                page = pdf[index]
                width, height = float(page.mediabox.width), float(page.mediabox.height)
                text = page.extract_text() or ""
            pages.append(
                Page(
                    number=index + 1,
                    width=width,
                    height=height,
                    content_type="digital" if text.strip() else "ambiguous",
                    method="native" if text.strip() else "none",
                    coverage=int(bool(text.strip())),
                )
            )
            if not text.strip():
                notices.append("ocr_required")
                continue
            entry = Block(block_id=f"pdf-{order}", reading_order=order, page_number=index + 1, raw_text=text)
            _write(spool, entry)
            order += 1
    return pages, notices


def _recover(path: Path, spool: BinaryIO) -> tuple[list[Page], list[str]]:
    """Пробует восстановить структуру копии через qpdf без изменения оригинала."""
    import pikepdf

    with TemporaryDirectory() as directory:
        repaired = Path(directory) / "repaired.pdf"
        try:
            with pikepdf.open(path, attempt_recovery=True) as source:
                _count(len(source.pages))
                source.save(repaired)
            pages, notes = _pdf(repaired, spool)
            return pages, ["qpdf_repaired", *notes]
        except pikepdf.PasswordError as exc:
            raise _Rejected("PDF защищён паролем.") from exc
        except (_Rejected, MemoryError):
            raise
        except Exception:
            pass
    for engine in ("pdfium", "pypdf"):
        spool.seek(0)
        spool.truncate()
        try:
            return _alternative(path, spool, engine)
        except (_Rejected, MemoryError):
            raise
        except Exception as exc:
            if engine == "pypdf":
                raise ValueError("Не удалось прочитать PDF.") from exc


def _read(spool: BinaryIO) -> Iterator[Block]:
    with spool:
        spool.seek(0)
        for line in spool:
            yield Block.model_validate_json(line)


def extract(path: Path, fmt: str) -> _Output:
    """Читает один источник внутри ограниченного процесса извлечения."""
    if fmt != "pdf":
        return _raster(path, fmt)
    spool = TemporaryFile()
    try:
        try:
            pages, notes = _pdf(path, spool)
        except (_Rejected, MemoryError):
            raise
        except Exception:
            spool.seek(0)
            spool.truncate()
            pages, notes = _recover(path, spool)
        return tuple(pages), _read(spool), tuple(dict.fromkeys(notes))
    except BaseException:
        spool.close()
        raise
