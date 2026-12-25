"""Извлекает структуру OpenDocument Text и текст RTF без офисного приложения."""

from collections.abc import Iterator
from pathlib import Path
import re
from zipfile import ZipFile

from defusedxml import ElementTree as xml
from striprtf.striprtf import rtf_to_text

from ..contracts import Block
from .office_common import FormatLimit, _ArchiveBudget, _block, _open_bounded, rows


def _name(value: str) -> str:
    return value.rsplit("}", 1)[-1]


def _attribute(element, name: str) -> str:
    return next((value for key, value in element.attrib.items() if _name(key) == name), "")


def _odt_text(element) -> str:
    """Восстанавливает явные разделители и ограничивает размер раскрытого абзаца или ячейки."""
    parts: list[str] = []
    remaining = 4 * 1024 * 1024

    def append(text: str, count: int = 1) -> None:
        nonlocal remaining
        if count < 1 or len(text) * count > remaining:
            raise FormatLimit("Превышен лимит текста ODT или неверно число повторов")
        if text:
            parts.append(text * count)
            remaining -= len(text) * count

    def visit(node, depth: int) -> None:
        if depth > 128:
            raise FormatLimit("Превышена глубина вложенности ODT")
        name = _name(node.tag)
        if name == "s":
            append(" ", int(_attribute(node, "c") or 1))
        elif name == "tab":
            append("\t")
        elif name == "line-break":
            append("\n")
        append(node.text or "")
        for child in node:
            visit(child, depth + 1)
            append(child.tail or "")

    visit(element, 0)
    return "".join(parts)


def _odt_rows(table):
    total = 0
    for row in table.iter():
        if _name(row.tag) != "table-row":
            continue
        cells = []
        repeat = int(_attribute(row, "number-rows-repeated") or 1)
        for cell in row:
            if _name(cell.tag) not in {"table-cell", "covered-table-cell"}:
                continue
            count = int(_attribute(cell, "number-columns-repeated") or 1)
            if not 1 <= count <= 16384 - len(cells):
                raise FormatLimit("Недопустимое число столбцов ODT")
            cells.extend([_odt_text(cell)] * count)
        total += repeat * max(len(cells), 1)
        if repeat < 1 or total > 1_000_000:
            raise FormatLimit("Недопустимое число ячеек ODT")
        for _ in range(repeat):
            yield cells


def odt(
    path: Path,
    *,
    entry_limit: int | None = None,
    archive_limit: int | None = None,
) -> Iterator[Block]:
    """Выдаёт абзацы, ссылки и вложения в порядке следования в content.xml."""
    stack = []
    budget = _ArchiveBudget(limit=archive_limit)
    with ZipFile(path) as package, _open_bounded(
        package, "content.xml", entry_limit=entry_limit, budget=budget
    ) as stream:
        events = xml.iterparse(stream, events=("start", "end"), forbid_dtd=True)
        for i, (event, elem) in enumerate(events):
            name = _name(elem.tag)
            if event == "start":
                stack.append(name)
                continue
            stack.pop()
            address = f"content.xml/{name}/{i}"
            if name == "image":
                target = _attribute(elem, "href")
                yield _block("image", "[изображение]", target or address)
            elif name == "a":
                link = _attribute(elem, "href")
                if link:
                    yield _block("text", link, address)
            elif name == "table" and "table" not in stack:
                yield from rows(_odt_rows(elem), address)
                elem.clear()
            elif name in {"h", "p", "title", "desc"} and "table" not in stack:
                kind = "text"
                if "note-body" in stack:
                    kind = "footnote"
                elif name == "h":
                    kind = "heading"
                elif "list-item" in stack:
                    kind = "list_item"
                elif name in {"title", "desc"} or "caption" in _attribute(elem, "style-name").lower():
                    kind = "caption"
                text = _odt_text(elem)
                if text:
                    yield _block(kind, text, address)
                elem.clear()


def rtf(path: Path) -> Iterator[Block]:
    """Читает RTF с его кодовой страницей. Двоичные объекты не активируются."""
    if path.stat().st_size > 32 * 1024 * 1024:
        raise FormatLimit("RTF превышает предел 32 МиБ")
    data = path.read_bytes()
    match = re.search(rb"\\ansicpg(\d{1,5})", data[:4096])
    encoding = "cp" + match[1].decode("ascii") if match else "cp1252"
    try:
        source = data.decode(encoding)
    except (LookupError, UnicodeDecodeError) as exc:
        raise ValueError("Не удалось прочитать кодировку RTF") from exc
    for i, image in enumerate(re.finditer(r"\\pict\b", source)):
        yield _block("image", "[изображение]", f"rtf/pict/{i}@{image.start()}")
    for i, link in enumerate(re.finditer(r'HYPERLINK\s+"([^"]+)"', source, re.I)):
        yield _block("text", link[1], f"rtf/link/{i}")
    for i, note in enumerate(re.finditer(r"\{\\footnote\b([^{}]*)\}", source)):
        value = rtf_to_text(note[1], encoding=encoding).strip()
        if value:
            yield _block("footnote", value, f"rtf/note/{i}")
    text = rtf_to_text(source, encoding=encoding)
    for i, paragraph in enumerate(text.splitlines()):
        if not paragraph.strip():
            continue
        address = f"rtf/paragraph/{i}"
        if paragraph.endswith("|") and "\\trowd" in source:
            yield from rows([paragraph[:-1].split("|")], address)
        else:
            yield _block("text", paragraph, address)
