"""Читает текстовые документы, сохраняя адреса, таблицы и ссылки без сетевых обращений."""

import codecs
from collections.abc import Iterable, Iterator
import csv
from io import TextIOWrapper
from pathlib import Path
import re

from ..contracts import Block, Cell, Table
from ..pipeline.formats import delimiter, encoding


_MAX_SPAN = 1024


def _span_value(attrs: dict, attr: str) -> int:
    """Проверяет атрибут colspan или rowspan и ограничивает его диапазоном 1..1024."""
    value = int(attrs.get(attr, "1"))
    if not 1 <= value <= _MAX_SPAN:
        raise ValueError(f"Значение {attr} вне допустимого диапазона 1..{_MAX_SPAN}")
    return value


def _block(n: int, kind: str, text: str, address: str, table: Table | None = None) -> Block:
    return Block(block_id=f"b{n}", reading_order=n, raw_text=text, block_type=kind, source_address=address, table=table)


def _rows(stream: TextIOWrapper, separator: str) -> Iterator[Block]:
    """Разбивает CSV по границам записей, включая многострочные поля в кавычках."""
    csv.field_size_limit(1024 * 1024)
    reader = csv.reader(stream, delimiter=separator, strict=True)
    rows = []
    size = start = order = 0
    for row in reader:
        if len(row) > 16384:
            raise ValueError("Слишком много столбцов CSV")
        rows.append(row or [""])
        size += sum(map(len, row)) + 64 * len(row)
        if len(rows) >= 256 or size >= 524288:
            yield _grid(rows, start, order)
            start += len(rows)
            rows.clear()
            size = 0
            order += 1
    if rows:
        yield _grid(rows, start, order)


def _grid(rows: list[list[str]], start: int, order: int) -> Block:
    cells = tuple(Cell(row=r, column=c, text=value) for r, row in enumerate(rows) for c, value in enumerate(row))
    table = Table(rows=len(rows), columns=max(map(len, rows)), cells=cells)
    return _block(order, "table", "\n".join("\t".join(row) for row in rows), f"row:{start + 1}", table)


def _reference(value: str) -> str:
    """Оставляет ссылки данными, исключая исполняемые схемы и содержимое data URI."""
    compact = "".join(value.split()).lower()
    return value if ":" not in compact or compact.startswith(("https:", "http:", "mailto:")) else ""


class _Markup:
    """Принимает события XML/HTML без накопления дерева всего документа."""

    kinds = {
        **{f"h{i}": "heading" for i in range(1, 7)},
        "title": "heading",
        "heading": "heading",
        "subtitle": "heading",
        "li": "list_item",
        "item": "list_item",
        "note": "footnote",
        "footnote": "footnote",
        "caption": "caption",
        "figcaption": "caption",
        "p": "text",
        "div": "text",
        "section": "section",
        "article": "section",
        "para": "text",
        "pre": "text",
        "header": "header",
        "footer": "footer",
        "blockquote": "text",
    }
    ignored = {"script", "style", "object", "embed", "iframe", "template", "noscript"}

    def __init__(self, html: bool) -> None:
        self.html = html
        self.blocks: list[Block] = []
        self.stack: list[tuple[str, str, dict]] = []
        self.spans: dict[int, tuple[int, int]] = {}
        self.fragments: list[str] = []
        self.cells: list[Cell] = []
        self.row = -1
        self.column = self.skip = self.order = self.offset = 0
        self.in_cell = False
        self.active_table = False
        self.list_ids: dict[int, str] = {}

    def _emit(self, kind, text, table=None):
        if text:
            block = _block(self.order, kind, text, f"element:{self.offset}:{self.order}", table)
            if kind == "list_item":
                depth = len(self.stack)
                parent = max((i for i in self.list_ids if i < depth), default=0)
                block = block.model_copy(update={"parent_id": self.list_ids.get(parent)})
                self.list_ids[depth] = block.block_id
            self.blocks.append(block)
            self.order += 1

    def _flush(self):
        if self.in_cell:
            return
        kind = next((k for _, k, _ in reversed(self.stack) if k), "text")
        self._emit(kind, "".join(self.fragments).strip())
        self.fragments.clear()

    def start(self, tag: str, attrs: dict) -> None:
        """Восстанавливает назначение текстового блока и адрес вложенного объекта."""
        name = tag.rsplit("}", 1)[-1].lower()
        self.offset += 1
        if self.skip or name in self.ignored:
            self.skip += 1
            return
        inline = self.html or name in {"a", "b", "i", "em", "span", "strong", "td", "th", "tr", "br"}
        kind = self.kinds.get(name, "" if inline else "text")
        if attrs.get("role") == "doc-footnote" or "footnote" in attrs.get("class", "").lower():
            kind = "footnote"
        if name in {"p", "div"} and any(k in ("list_item", "footnote", "caption") for _, k, _ in self.stack):
            kind = ""
        if kind or name in ("table", "img", "image"):
            self._flush()
        self.stack.append((name, kind, attrs))
        if name == "table":
            if self.active_table:
                raise ValueError("Вложенную таблицу нельзя представить без потери структуры")
            self.active_table = True
            self.row = -1
            self.spans.clear()
        elif name == "tr":
            self.column = 0
            self.row += 1
        elif name in {"td", "th"}:
            self._flush()
            self.in_cell = True
        elif name in {"img", "image"}:
            ref = _reference(attrs.get("src", attrs.get("href", "")))
            text = f"[изображение] {attrs.get('alt', '')} {ref}".strip()
            if self.in_cell:
                self.fragments.append(text)
            else:
                self._emit("image", text)
        elif name == "br":
            self.fragments.append("\n")

    def data(self, value: str) -> None:
        """Сохраняет исходные пробелы внутри блока."""
        if not self.skip:
            self.fragments.append(value)

    def end(self, tag: str) -> None:
        """Завершает блок, ссылку либо структурированную таблицу."""
        if self.skip:
            self.skip -= 1
            return
        name, kind, attrs = self.stack[-1]
        if ref := _reference(attrs.get("href", "")):
            self.fragments.append(f" ({ref})")
        if kind:
            self._flush()
        if name in {"td", "th"}:
            if self.row < 0:
                raise ValueError("Ячейка вне строки")
            span = _span_value(attrs, "colspan")
            while self.column in self.spans:
                end, width = self.spans[self.column]
                if self.row >= end:
                    break
                self.column += width
            height = _span_value(attrs, "rowspan")
            if height > 1:
                self.spans[self.column] = (self.row + height, span)
            self.cells.append(
                Cell(
                    row=self.row,
                    column=self.column,
                    text="".join(self.fragments).strip(),
                    header=name == "th" or any(tag == "thead" for tag, _, _ in self.stack),
                    column_span=span,
                    row_span=height,
                )
            )
            self.fragments.clear()
            self.in_cell = False
            self.column += span
        if name == "table":
            if self.cells:
                table = Table(
                    rows=self.row + 1,
                    columns=max(c.column + c.column_span for c in self.cells),
                    cells=tuple(self.cells),
                )
                self._emit("table", "\n".join(c.text for c in self.cells), table)
                self.cells.clear()
            self.active_table = False
        self.list_ids.pop(len(self.stack), None)
        self.stack.pop()

    def close(self) -> None:
        """Отдаёт текст после последнего элемента."""
        self._flush()


def _markup(chunks: Iterable[str], *, html: bool) -> Iterator[Block]:
    from lxml import etree

    target = _Markup(html)
    if html:
        parser = etree.HTMLParser(target=target, no_network=True, encoding="utf-8")
    else:
        parser = etree.XMLParser(
            target=target, no_network=True, resolve_entities=False, load_dtd=False, encoding="utf-8"
        )
    tail = ""
    for chunk in chunks:
        if not html and "<!DOCTYPE" in (tail + chunk).upper():
            raise ValueError("DTD отключены")
        tail = chunk[-16:]
        parser.feed(chunk.encode())
        yield from target.blocks
        target.blocks.clear()
    parser.close()
    yield from target.blocks


def _markdown(stream: TextIOWrapper) -> Iterator[str]:
    from html import escape
    from markdown_it import MarkdownIt

    renderer = MarkdownIt("commonmark").enable("table")
    lines = []
    size = 0
    for line in iter(lambda: stream.readline(4194305), ""):
        if re.match(r"^\[\^[^\]\n]+\]:", line):
            line = f'<p role="doc-footnote">{escape(line.strip())}</p>\n\n'
        lines.append(line)
        size += len(line)
        if size >= 1048576 and not line.strip():
            yield renderer.render("".join(lines))
            lines.clear()
            size = 0
        if size > 4194304:
            raise ValueError("Слишком большой непрерывный фрагмент Markdown")
    if lines:
        yield renderer.render("".join(lines))


def extract(path: Path, fmt: str) -> Iterator[Block]:
    """Декодирует источник частями и передаёт блоки без промежуточной конвертации в PDF."""
    with path.open("rb") as source:
        sample = source.read(65536)
        codec = encoding(sample, final=len(sample) < 65536)
        if sample.isascii() and len(sample) == 65536 and codec == "utf-8-sig":
            for part in iter(lambda: source.read(65536), b""):
                if not part.isascii():
                    codec = encoding(part, final=len(part) < 65536)
                    break
        source.seek(0)
        with TextIOWrapper(source, encoding=codec, newline="") as stream:
            if fmt == "csv":
                separator = delimiter(codecs.getincrementaldecoder(codec)().decode(sample))
                if not separator:
                    raise ValueError("Не определён разделитель")
                yield from _rows(stream, separator)
            elif fmt == "md":
                yield from _markup(_markdown(stream), html=True)
            elif fmt == "html" and path.stat().st_size <= 262144:
                from bs4 import BeautifulSoup

                yield from _markup([str(BeautifulSoup(stream.read(), "html5lib"))], html=True)
            elif fmt in ("html", "xml"):
                yield from _markup(iter(lambda: stream.read(65536), ""), html=fmt == "html")
            else:
                order = 0
                for n, line in enumerate(iter(lambda: stream.readline(262144), ""), 1):
                    text = line.rstrip("\r\n")
                    if text.strip():
                        kind = "list_item" if re.match(r"^\s*(?:[-•*]|\d+[.)])\s+", text) else "text"
                        yield _block(order, kind, text, f"line:{n}")
                        order += 1
