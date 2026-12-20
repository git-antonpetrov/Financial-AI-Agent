"""Восстанавливает последовательность чтения и обратные связи между блоками."""

from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from itertools import groupby
import re
from tempfile import TemporaryFile

from ..contracts import Block, Page

_NUMBER = re.compile(r"^(\d+(?:\.\d+)*[.)]|\d+(?:\.\d+)+)\s+")
_APPENDIX = re.compile(r"^приложение(?:\s+№?\s*[\dА-Яа-я]+)?(?:\s|$)", re.I)
_MARKER = re.compile(r"\[\^?[\w-]+\]|[⁰¹²³⁴⁵⁶⁷⁸⁹]+|\*+")
_TEXT = {"text", "list_item"}


def _margin(item: Block, page: Page) -> tuple[str, str, int, int] | None:
    box = item.bounding_box
    if not box or item.block_type not in {"text", "heading"} or len(item.raw_text) > 200:
        return None
    text = " ".join(item.raw_text.split())
    if text.isdecimal() and text != str(page.number):
        return None
    x = round(10 * (box.left + box.right) / page.width)
    y = round(20 * (box.top + box.bottom) / page.height)
    if re.fullmatch(r"(?:стр\.?\s*)?\d+(?:\s+из\s+\d+)?", text, re.I):
        text = "#"
    if box.bottom <= page.height * 0.1:
        return ("header", text, x, y)
    if box.top >= page.height * 0.9:
        return ("footer", text, x, y)
    return None


def _columns(items: list[Block], width: float, offset: float = 0) -> list[Block]:
    """Ищет вертикальный пробел между колонками с перекрытием по высоте."""
    lines = [b.bounding_box for b in items if b.block_type in _TEXT and b.bounding_box]
    if len(lines) < 4:
        return items
    best = 0
    split = 0.0
    for i in range(5, 16):
        edge = offset + width * i / 20
        left = [b for b in lines if b.right <= edge - width * 0.01]
        right = [b for b in lines if b.left >= edge + width * 0.01]
        score = min(len(left), len(right)) - (len(lines) - len(left) - len(right))
        if score <= best or min(len(left), len(right)) < 2:
            continue
        if max(min(b.top for b in side) for side in (left, right)) >= min(
            max(b.bottom for b in side) for side in (left, right)
        ):
            continue
        split, best = edge, score
    if not best:
        return items
    output = []
    sides = [[], []]
    for item in items:
        box = item.bounding_box
        if not box or box.left < split < box.right:
            output.extend(sides[0] + sides[1])
            sides = [[], []]
            output.append(item)
        else:
            sides[int(box.left >= split)].append(item)
    return output + [_item for side in sides for _item in _columns_relative(side)]


def _columns_relative(side: list[Block]) -> list[Block]:
    """Повторяет разбиение внутри широкой колонки для трёхполосной вёрстки."""
    boxes = [b.bounding_box for b in side if b.bounding_box]
    if len(boxes) < 4:
        return side
    left = min(b.left for b in boxes)
    width = max(b.right for b in boxes) - left
    return _columns(side, width, left)


def _ordered(blocks: Iterable[Block], pages: Sequence[Page]) -> Iterator[Block]:
    """Считает повторы на разных страницах, временно сохраняя блоки на диске."""
    counts = Counter()
    with TemporaryFile() as spool:
        for number, group in groupby(blocks, key=lambda b: b.page_number):
            page = pages[number - 1]
            seen = set()
            for item in group:
                if key := _margin(item, page):
                    seen.add(key)
                spool.write(item.model_dump_json().encode() + b"\n")
                if spool.tell() > 512 << 20:
                    raise ValueError("Превышен размер разметки документа")
            counts.update(seen)
        spool.seek(0)
        stream = (Block.model_validate_json(data) for data in spool)
        for number, group in groupby(stream, key=lambda b: b.page_number):
            page = pages[number - 1]
            main = []
            notes = []
            for item in group:
                key = _margin(item, page)
                box = item.bounding_box
                if key and counts[key] >= 2:
                    item = item.model_copy(update={"block_type": key[0]})
                elif (
                    box
                    and item.block_type in _TEXT
                    and (box.right < page.width * 0.21 or box.left > page.width * 0.79)
                    and re.match(r"^(?:примечание|важно|справочно)\b", item.raw_text, re.I)
                ):
                    notes.append(item)
                    continue
                main.append(item)
            ordered = _columns(main, page.width)
            owners = [b for b in ordered if b.bounding_box and b.block_type in _TEXT]
            for note in notes:
                owner = min(owners, key=lambda b: abs(b.bounding_box.top - note.bounding_box.top), default=None)
                ordered.append(
                    note.model_copy(
                        update={
                            "block_type": "footnote",
                            "quality_flags": (*note.quality_flags, "side_note"),
                            "parent_id": owner.block_id if owner else None,
                        }
                    )
                )
            yield from ordered


def structure(blocks: Iterable[Block], pages: Sequence[Page]) -> Iterator[Block]:
    """Проставляет порядок и ссылается только на уже выданные блоки."""
    numbers = {}
    refs = {}
    previous = None
    refs_page = None
    section = None
    for order, item in enumerate(_ordered(blocks, pages) if pages else blocks):
        text = item.raw_text.strip()
        kind = item.block_type
        parent = item.parent_id
        flags = item.quality_flags
        if refs_page != item.page_number:
            refs.clear()
            refs_page = item.page_number
        if kind in _TEXT | {"heading", "section"} and _APPENDIX.match(text):
            kind = "section"
            section = item.block_id
            numbers.clear()
            refs.clear()
        elif kind in {"text", "footnote", "list_item"} and (marker := _MARKER.match(text)) and marker.group() in refs:
            kind = "footnote"
            parent = parent or refs[marker.group()]
        elif kind in _TEXT and (match := _NUMBER.match(text)):
            key = match.group(1).rstrip(".)")
            kind = "list_item"
            prefix = key.rpartition(".")[0]
            numbers = {n: ref for n, ref in numbers.items() if key.startswith(n + ".")}
            parent = parent or numbers.get(prefix, section)
            numbers[key] = item.block_id
        elif (
            kind == "text"
            and previous
            and item.page_number
            and previous.page_number == item.page_number - 1
            and text
            and text[0].islower()
            and not previous.raw_text.rstrip().endswith((".", "!", "?"))
        ):
            parent = parent or previous.block_id
            flags = (*flags, "continued")
        if kind in _TEXT | {"table"}:
            markers = set(_MARKER.findall(text))
            if item.table:
                for cell in item.table.cells:
                    markers.update(_MARKER.findall(cell.text))
            for mark in markers:
                refs[mark] = item.block_id if mark not in refs else None
        if kind in _TEXT:
            previous = item
        elif kind not in {"header", "footer", "footnote", "image", "chart"}:
            previous = None
        yield item.model_copy(
            update={"reading_order": order, "block_type": kind, "parent_id": parent, "quality_flags": flags}
        )
