"""Читает офисные документы без запуска приложений, макросов и обновления ссылок."""

from collections.abc import Iterable, Iterator
from itertools import islice
from pathlib import Path
from tempfile import TemporaryFile
from xml.etree.ElementTree import ParseError
from zipfile import ZipFile

from defusedxml import ElementTree as xml
from defusedxml.common import DefusedXmlException
from lxml.etree import XMLSyntaxError

from ..contracts import Block, BlockType, Cell, Table


MAX_ENTRY_BYTES = 256 << 20
MAX_ARCHIVE_BYTES = 512 << 20


class FormatLimit(ValueError):
    """Прерывает извлечение до раздувания повторяющихся структур."""


class _ArchiveBudget:
    """Учитывает суммарный объём фактически распакованных байт одного ZIP-архива."""

    def __init__(self, limit: int | None = None) -> None:
        self.limit = MAX_ARCHIVE_BYTES if limit is None else limit
        self.used = 0

    def consume(self, count: int) -> None:
        """Увеличивает счётчик распакованных байт и прерывает чтение при превышении лимита."""
        self.used += count
        if self.used > self.limit:
            raise FormatLimit("Превышен лимит распакованных данных ZIP-архива")


class _BoundedStream:
    """Ограничивает число фактически распакованных байт при потоковом чтении записи ZIP."""

    def __init__(
        self,
        stream,
        *,
        entry_limit: int | None = None,
        budget: _ArchiveBudget | None = None,
    ) -> None:
        self._stream = stream
        self._entry_limit = MAX_ENTRY_BYTES if entry_limit is None else entry_limit
        self._budget = budget
        self._read_bytes = 0

    def read(self, size: int | None = -1) -> bytes:
        """Читает порцию байт из потока с проверкой фактического лимита записи и архива."""
        if size == 0:
            return b""
        remaining = self._entry_limit - self._read_bytes
        if self._budget is not None:
            remaining = min(remaining, self._budget.limit - self._budget.used)
        if remaining < 0:
            raise FormatLimit("Превышен лимит распакованных данных ZIP-архива")
        # Читает не более remaining + 1 байт, чтобы обнаружить переполнение без буферизации всего потока.
        to_read = remaining + 1 if size is None or size < 0 or size > remaining else size
        chunk = self._stream.read(to_read)
        if not chunk:
            return chunk
        self._read_bytes += len(chunk)
        if self._read_bytes > self._entry_limit:
            raise FormatLimit("Превышен лимит распакованной записи ZIP")
        if self._budget is not None:
            self._budget.consume(len(chunk))
        return chunk

    def __enter__(self) -> "_BoundedStream":
        return self

    def __exit__(self, exc_type, exc, tb):
        return self._stream.__exit__(exc_type, exc, tb)

    def close(self) -> None:
        """Закрывает нижележащий поток записи архива."""
        self._stream.close()


def _open_bounded(
    archive: ZipFile,
    name: str,
    *,
    entry_limit: int | None = None,
    budget: _ArchiveBudget | None = None,
) -> _BoundedStream:
    """Открывает запись ZIP с контролем фактического числа распакованных байт."""
    return _BoundedStream(archive.open(name), entry_limit=entry_limit, budget=budget)


def _block(kind: BlockType, text: str, address: str, table: Table | None = None) -> Block:
    return Block(block_id="part", reading_order=0, block_type=kind, raw_text=text, source_address=address, table=table)


def rows(values: Iterable[Iterable[str]], address: str) -> Iterator[Block]:
    """Разделяет длинные таблицы по строкам, сохраняя позицию в исходном листе."""
    start = 1
    matrix: list[list[str]] = []
    length = 0
    for row in values:
        data = list(islice(row, 16385))
        if len(data) > 16384:
            raise FormatLimit("Слишком много столбцов")
        if matrix and (length > 262144 or len(matrix) >= 128):
            yield from _grid(matrix, address, start)
            start += len(matrix)
            matrix, length = [], 0
        matrix.append(data)
        length += sum(len(value) for value in data) + len(data) * 64
    yield from _grid(matrix, address, start)


def _grid(matrix: list[list[str]], address: str, start: int) -> Iterator[Block]:
    width = max(map(len, matrix), default=0)
    if not width:
        return
    cells = tuple(Cell(row=i, column=j, text=text) for i, row in enumerate(matrix) for j, text in enumerate(row))
    table = Table(rows=len(matrix), columns=width, cells=cells)
    yield _block("table", "\n".join("\t".join(row) for row in matrix), f"{address}/row/{start}", table)


def _preflight(archive: ZipFile) -> None:
    """Запрещает DTD, сущности и превышение фактического объёма распаковки до передачи XML библиотекам."""
    budget = _ArchiveBudget()
    for name in archive.namelist():
        if not name.lower().endswith((".xml", ".rels")):
            continue
        with _open_bounded(archive, name, budget=budget) as stream:
            for _, element in xml.iterparse(stream, forbid_dtd=True):
                element.clear()


def _word(path: Path) -> Iterator[Block]:
    from docx import Document
    from docx.table import Table as WordTable

    document = Document(path)
    for i, item in enumerate(document.iter_inner_content()):
        address = f"word/document.xml/body/{i}"
        if isinstance(item, WordTable):
            yield from rows(([cell.text for cell in row.cells] for row in item.rows), address)
            continue
        style = (item.style.name or "").lower() if item.style else ""
        kind: BlockType = "text"
        if style.startswith(("heading", "title", "заголовок")) or item._p.xpath("./w:pPr/w:outlineLvl"):
            kind = "heading"
        elif style.startswith(("list", "список")) or item._p.xpath("./w:pPr/w:numPr"):
            kind = "list_item"
        elif style.startswith(("caption", "название")):
            kind = "caption"
        if item.text:
            yield _block(kind, item.text, address)
        for picture in item._p.xpath(".//wp:docPr"):
            label = picture.get("descr") or picture.get("title") or picture.get("name")
            if label:
                yield _block("caption", label, address)
    with ZipFile(path) as package:
        budget = _ArchiveBudget()
        for name in package.namelist():
            if not name.startswith("word/") or not name.endswith(".xml"):
                continue
            part = name[5:]
            if part.startswith(("footnotes", "endnotes")):
                kind = "footnote"
            elif part.startswith(("header", "footer")):
                kind = "header" if part.startswith("header") else "footer"
            else:
                continue
            with _open_bounded(package, name, budget=budget) as stream:
                for _, elem in xml.iterparse(stream, forbid_dtd=True):
                    if elem.tag.endswith("}p"):
                        text = "".join(child.text or "" for child in elem.iter() if child.tag.endswith("}t"))
                        if text:
                            yield _block(kind, text, name)
                        elem.clear()


def _excel(path: Path) -> Iterator[Block]:
    from openpyxl import load_workbook

    book = load_workbook(path, read_only=True, keep_links=False, data_only=False)
    try:
        for sheet in book.worksheets:
            address = f"sheet/{sheet.title}"
            yield _block("heading", sheet.title, address)
            # Размеры листа из метаданных иногда меньше фактической области.
            sheet.reset_dimensions()
            yield from rows((("" if value is None else str(value) for value in row) for row in sheet.values), address)
    finally:
        book.close()


def _slides(path: Path) -> Iterator[Block]:
    from pptx import Presentation
    from pptx.enum.shapes import MSO_SHAPE_TYPE

    def shapes(items, parent):
        for item in items:
            address = f"{parent}/shape/{item.shape_id}"
            if item.shape_type == MSO_SHAPE_TYPE.GROUP:
                yield from shapes(item.shapes, address)
            elif item.has_table:
                yield from rows(([cell.text for cell in row.cells] for row in item.table.rows), address)
            elif item.has_chart:
                yield _block("chart", "[график]", address)
            elif item.has_text_frame:
                for paragraph in item.text_frame.paragraphs:
                    if not paragraph.text:
                        continue
                    kind = "heading" if item == getattr(items, "title", None) else "text"
                    if paragraph.level or paragraph._p.xpath(".//a:buChar|.//a:buAutoNum"):
                        kind = "list_item"
                    yield _block(kind, paragraph.text, address)

    for i, slide in enumerate(Presentation(path).slides, 1):
        address = f"slide/{i}"
        yield from shapes(slide.shapes, address)
        if slide.has_notes_slide:
            notes = slide.notes_slide.notes_text_frame
            if notes and notes.text:
                yield _block("footnote", notes.text, address + "/notes")


def _resources(path: Path) -> Iterator[Block]:
    """Сохраняет адреса вложений в оригинале и цели ссылок без сетевых запросов."""
    with ZipFile(path) as package:
        budget = _ArchiveBudget()
        for name in package.namelist():
            if name.startswith(("word/media/", "xl/media/", "ppt/media/")) and name.lower().endswith(
                (".jpg", ".jpeg", ".png", ".tif", ".tiff", ".bmp", ".gif", ".webp", ".svg", ".emf", ".wmf")
            ):
                yield _block("image", "[изображение]", name)
            if name.endswith(".rels"):
                with _open_bounded(package, name, budget=budget) as stream:
                    for _, rel in xml.iterparse(stream, forbid_dtd=True):
                        target = rel.get("Target")
                        if rel.get("Type", "").endswith("/hyperlink") and target:
                            yield _block("text", target, f"{name}#{rel.get('Id')}")
                        elem_type = rel.get("Type", "")
                        if elem_type.endswith("/image") and rel.get("TargetMode") == "External":
                            yield _block("image", "[изображение]", f"{name}#{rel.get('Id')}")


def _office_xml(path: Path, fmt: str) -> Iterator[Block]:
    """Не смешивает частичный результат основного парсера с резервным."""
    parser = {"docx": _word, "xlsx": _excel, "pptx": _slides}[fmt]
    with TemporaryFile() as buffer:
        try:
            for block in parser(path):
                buffer.write(block.model_dump_json().encode() + b"\n")
                if buffer.tell() > 512 * 1024 * 1024:
                    raise FormatLimit("Слишком большой результат извлечения")
        except (FormatLimit, DefusedXmlException):
            raise
        except (ValueError, KeyError, TypeError, IndexError, AttributeError, ParseError, XMLSyntaxError):
            from . import poi

            yield from poi.extract(path, fmt)
        else:
            buffer.seek(0)
            for line in buffer:
                yield Block.model_validate_json(line)
    yield from _resources(path)


def extract(path: Path, fmt: str) -> Iterator[Block]:
    """Возвращает блоки с непрерывной нумерацией и адресами в исходном документе."""
    from .office_text import odt, rtf

    if fmt == "rtf":
        blocks = rtf(path)
    else:
        with ZipFile(path) as archive:
            _preflight(archive)
        blocks = odt(path) if fmt == "odt" else _office_xml(path, fmt)
    for i, block in enumerate(blocks):
        yield block.model_copy(update={"block_id": f"office-{i}", "reading_order": i})
