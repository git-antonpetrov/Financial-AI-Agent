"""Готовит связанные представления документа поверх проверенного потока блоков."""

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from html import escape
import re
from typing import BinaryIO

from ..contracts import Block, Table

_MARK = re.compile(r"\[\^?([\w-]+)\]|([¹²³⁴⁵⁶⁷⁸⁹⁰]+)|(\*{1,3})(?!\*)")
_DIGITS = str.maketrans("⁰¹²³⁴⁵⁶⁷⁸⁹", "0123456789")
_ROW = re.compile(r"^(.*?/row/|row:|sheet/\d+/)(\d+)$")
_TITLE = re.compile(r"^(?:таблица\b|продолжение\s+таблицы|единиц[аы]\s+измерения|ед\.\s*изм\.)", re.I)
_NOTE = re.compile(r"^(?:примечани[ея]|источник)\b", re.I)
_LIMIT = 8 << 20
_IDENTITY = re.compile(r"^(продолжение\s+)?таблиц[аы]\s*№?\s*(\d+(?:\.\d+)*)?", re.I)


def value(block: Block) -> str:
    """Выбирает проверенную версию текста без изменения оригинала.

    Пустые и пробельные варианты пропускаются, чтобы пустой ``corrected_text``
    не скрывал исходный текст. Если содержательного текста нет, возвращает
    пустую строку и не обрывает вызывающий код через StopIteration.
    """
    for item in (block.corrected_text, block.normalized_text, block.raw_text):
        if item is None:
            continue
        text = item.strip()
        if text:
            return text
    return ""


@dataclass(frozen=True)
class Presentation:
    """Сохраняет адреса использованных условий вместе с текстом для чтения и поиска."""

    block: Block
    markdown: str
    search: str
    related: tuple[str, ...]


def _markdown(text: str) -> str:
    return escape(text, quote=False).replace("\\", "\\\\").replace("|", "\\|").replace("\n", "<br>")


def _values(block: Block) -> Table:
    """Применяет проверенные равнодлинные замены к представлению, не меняя исходные ячейки."""
    table = block.table
    if not table or not block.corrected_text or block.raw_text == block.corrected_text:
        return table
    if len(block.raw_text) != len(block.corrected_text) or block.normalized_text is not None:
        return table
    cursor = 0
    cells = []
    for cell in sorted(table.cells, key=lambda c: (c.row, c.column)):
        if not cell.text:
            cells.append(cell)
            continue
        start = block.raw_text.find(cell.text, cursor)
        if start < 0 or block.raw_text[cursor:start].strip():
            raise ValueError("Не удалось сопоставить текст с сеткой таблицы")
        cursor = start + len(cell.text)
        cells.append(cell.model_copy(update={"text": block.corrected_text[start:cursor]}))
    if block.raw_text[cursor:].strip():
        raise ValueError("Вне ячеек остался текст таблицы")
    return table.model_copy(update={"cells": tuple(cells)})


def _table(table: Table, inherited: tuple[str, ...]) -> tuple[str, str, tuple[str, ...]]:
    """Разворачивает диапазоны только в пределах бюджета и сохраняет пустые позиции."""
    if table.rows * table.columns > 500_000:
        raise ValueError("Превышен предел представления таблицы")
    grid = [[""] * table.columns for _ in range(table.rows)]
    headings = set()
    groups = set()
    data_rows = set()
    budget = _LIMIT
    for cell in table.cells:
        span = cell.row_span * cell.column_span
        budget -= (len(cell.text) + 1) * span
        if budget < 0:
            raise ValueError("Слишком большой диапазон объединённых ячеек")
        if cell.header:
            headings.add(cell.row)
        elif cell.text.strip():
            data_rows.add(cell.row)
        if cell.column_span > 1:
            groups.add(cell.row)
        for row in range(cell.row, cell.row + cell.row_span):
            for column in range(cell.column, cell.column + cell.column_span):
                grid[row][column] = cell.text.strip()
    depth = 0
    while depth in headings and depth not in data_rows and depth < table.rows:
        depth += 1
    if not depth and not inherited and table.rows > 1 and any(grid[0]):
        if not headings and not any(re.fullmatch(r"[-+\d., %]+", v) for v in grid[0] if v):
            depth = 1
            while depth < table.rows - 1 and depth - 1 in groups:
                if any(re.fullmatch(r"[-+\d., %]+", v) for v in grid[depth] if v):
                    break
                depth += 1
    labels = []
    for col in range(table.columns):
        parts = dict.fromkeys(grid[r][col] for r in range(depth) if grid[r][col])
        labels.append(" / ".join(parts) or (inherited[col] if col < len(inherited) else f"Столбец {col + 1}"))
    if inherited and grid[0] == list(inherited):
        depth = max(depth, 1)
    if (sum(map(len, labels)) + 6 * table.columns) * (table.rows - depth + 1) > _LIMIT:
        raise ValueError("Слишком большое поисковое представление таблицы")

    def line(cells: list[str]) -> str:
        return "| " + " | ".join(map(_markdown, cells)) + " |"

    markdown = [line(labels), line(["---"] * table.columns)]
    rows = []
    for row in grid[depth:]:
        markdown.append(line(row))
        rows.append(" | ".join(f"{label}: {v}" for label, v in zip(labels, row, strict=True)))
    return "\n".join(markdown), "\n".join(rows) or " | ".join(labels), tuple(labels)


def _markers(text: str) -> Iterator[str]:
    for match in _MARK.finditer(text):
        yield next(s for s in match.groups() if s).translate(_DIGITS)


def _blocks(stream: BinaryIO) -> Iterator[tuple[int, Block]]:
    stream.seek(0)
    while True:
        offset = stream.tell()
        line = stream.readline()
        if not line:
            return
        yield offset, Block.model_validate_json(line)


def present(stream: BinaryIO) -> Iterator[Presentation]:
    """Разрешает обратные ссылки по смещениям JSONL без загрузки всего документа в память."""
    offsets = {}
    links = defaultdict(list)
    notes = defaultdict(list)
    titles = []
    last = None
    for offset, block in _blocks(stream):
        offsets[block.block_id] = offset
        if block.block_type in {"header", "footer"}:
            continue
        text = value(block)
        if block.block_type == "footnote":
            marker = next(_markers(text.split(maxsplit=1)[0]), None) if text else None
            if match := re.match(r"^(\d+)[.)\s]", text):
                marker = match[1]
            if marker and "side_note" not in block.quality_flags:
                notes[block.page_number, marker].append(block.block_id)
            if block.parent_id:
                links[block.parent_id].append(block.block_id)
            continue
        if "continued" in block.quality_flags and block.parent_id:
            links[block.parent_id].append(block.block_id)
        if block.table:
            links[block.block_id].extend(titles)
        if last and last.table and _NOTE.match(text):
            links[last.block_id].append(block.block_id)
            continue
        if block.block_type == "caption" or _TITLE.match(text):
            titles = [*titles[-2:], block.block_id]
        else:
            titles = []
        last = block

    def get(identifier: str) -> Block:
        pos = stream.tell()
        stream.seek(offsets[identifier])
        item = Block.model_validate_json(stream.readline())
        stream.seek(pos)
        return item

    previous = None
    labels = ()
    title_ids = ()
    table_number = None
    remaining = 512 << 20
    for _, block in _blocks(stream):
        text = value(block)
        markdown = text
        search = "" if block.block_type in {"header", "footer"} else text
        related = dict.fromkeys(links.get(block.block_id, ()))
        if block.table:
            captions = [i for i in related if offsets[i] < offsets[block.block_id]]
            identity = next((m for i in captions if (m := _IDENTITY.match(value(get(i))))), None)
            number = identity[2] if identity else None
            current = _ROW.match(block.source_address or "")
            prior = _ROW.match(previous.source_address or "") if previous else None
            carry = (
                previous
                and previous.table
                and previous.table.columns == block.table.columns
                and (
                    (
                        current
                        and prior
                        and current[1] == prior[1]
                        and int(current[2]) == int(prior[2]) + previous.table.rows
                    )
                    or (block.parent_id == previous.block_id and "continued" in block.quality_flags)
                    or (
                        previous.page_number
                        and block.page_number == previous.page_number + 1
                        and identity
                        and identity[1]
                        and (not number or number == table_number)
                    )
                )
            )
            table = _values(block)
            markdown, search, labels = _table(table, labels if carry else ())
            if not carry and current and block.table.rows == 1:
                by_column = {c.column: c.text for c in table.cells}
                labels = tuple(by_column.get(col) or f"Столбец {col + 1}" for col in range(block.table.columns))
            if carry:
                related.update(dict.fromkeys(title_ids))
            else:
                title_ids = tuple(captions)
                table_number = number
            previous = block
        elif (
            block.block_type not in {"header", "footer", "caption", "footnote"}
            and not _TITLE.match(text)
            and not _NOTE.match(text)
        ):
            previous = None
        parent = block.parent_id
        while parent and parent not in related:
            ancestor = get(parent)
            if (
                ancestor.table
                or ancestor.block_type not in {"heading", "section", "list_item"}
                and "continued" not in block.quality_flags
            ):
                break
            related[parent] = None
            related.update(dict.fromkeys(links.get(parent, ())))
            parent = ancestor.parent_id
            if len(related) > 128:
                raise ValueError("Слишком много связанных блоков")
        related.pop(block.block_id, None)
        if block.block_type != "footnote":
            sources = [block.block_id, *related]
            for source in sources:
                item = block if source == block.block_id else get(source)
                if item.block_type == "footnote":
                    continue
                for marker in set(_markers(search if item is block else value(item))):
                    matches = notes.get((item.page_number, marker), ())
                    if len(matches) == 1:
                        related[matches[0]] = None
        ids = tuple(sorted(related, key=offsets.__getitem__))
        if len(ids) > 128:
            raise ValueError("Слишком много связанных блоков")
        if search and ids:
            pieces = []
            size = len(search)
            for identifier in ids:
                item = get(identifier)
                if item.table:
                    continue
                size += len(value(item))
                if size > _LIMIT:
                    raise ValueError("Слишком большой контекст блока")
                pieces.append((item.reading_order, value(item)))
            pieces.append((block.reading_order, search))
            search = "\n".join(piece for _, piece in sorted(pieces))
        remaining -= len(markdown.encode()) + len(search.encode()) + sum(len(i.encode()) for i in ids)
        if remaining < 0:
            raise ValueError("Превышен размер представления документа")
        yield Presentation(block, markdown, search, ids)
