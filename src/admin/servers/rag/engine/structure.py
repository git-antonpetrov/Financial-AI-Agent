"""Строит адресуемые фрагменты и связи внутри одного результата обработки."""

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, replace
from hashlib import sha256
from io import BytesIO
import re
from typing import BinaryIO

from src.admin.document_processing import Block
from src.admin.document_processing.artifacts.presentation import present

from src.admin.servers.rag.engine import categories
from src.admin.servers.shared.documents.registry import index_text

_TOKEN = re.compile(r"\w{1,24}|[^\w\s]")
_BUDGET = 256
_LEVELS = ("приложение", "раздел", "глава", "статья", "часть", "пункт", "подпункт", "таблица")
_NUMBER = r"(\d+(?:\.\d+)*|[IVXLCDM]+|[а-яё])\b"
_NAMED = re.compile(r"^(" + "|".join(_LEVELS) + r')\s+№?\s*[«"]?' + _NUMBER, re.I)
_LIST = re.compile(r"^(\d+(?:\.\d+)*|[а-яё])([.)])(?:\s|$)", re.I)
_REFERENCE = re.compile(
    r"\b(приложени\w*|раздел\w*|глав\w*|стать\w*|ст\.|част\w*|ч\.|пункт\w*|п\.|подпункт\w*|таблиц\w*)"
    r'\s*№?\s*[«"]?' + _NUMBER, re.I
)
_CONDITION = re.compile(r"\b(?:если|исключени\w*|за исключением|кроме|при условии|услови\w*|не применяется)\b", re.I)
_QUALIFIED = re.compile(
    r"\b(?:пункт\w*|п\.)\s*(\d+(?:\.\d+)*)\s+(?:стать\w*|ст\.)\s*(\d+(?:\.\d+)*)", re.I
)


@dataclass(frozen=True)
class Chunk:
    """Сохраняет адрес строки правового индекса и позиции связанных фрагментов поколения."""

    text: str
    search: str
    path: str
    block: Block
    source_id: str
    locator: str
    links: tuple[int, ...]


def _pieces(text: str, budget: int) -> Iterator[tuple[int, str]]:
    """Разделяет длинный абзац по лексическим токенам, ограничивая также слитные строки."""
    start = 0
    for i, token in enumerate(_TOKEN.finditer(text)):
        if i and i % budget == 0:
            yield start, text[start:token.start()].rstrip()
            start = token.start()
    yield start, text[start:]


def _fits(text: str, budget: int) -> bool:
    """Проверяет бюджет представления без материализации всего списка токенов."""
    return len(next(_pieces(text, budget))[1]) == len(text)


def _heading(line: str, block: Block, in_article: bool) -> tuple[int, str] | None:
    """Определяет уровень по явной метке, нумерации либо заголовку исходного формата."""
    if block.block_type in {"footnote", "table"}:
        return None
    if match := _NAMED.match(line):
        level = _LEVELS.index(match[1].lower())
        return level, f"{_LEVELS[level].capitalize()} {match[2]}"
    if match := _LIST.match(line):
        level = 4 if in_article and match[2] == "." else 5
        if match[1].isalpha() or "." in match[1]:
            level = 6
        return level, f"{_LEVELS[level].capitalize()} {match[1]}"
    if match := re.match(r"^(#{1,6})\s+(.+)", line):
        return len(match[1]), match[2][:100]
    if block.block_type in {"section", "heading"}:
        return (1 if block.block_type == "section" else 2), line[:100]
    return None


def _references(text: str) -> Iterator[str]:
    """Приводит склоняемые и сокращённые имена к обозначениям узлов."""
    for match in _REFERENCE.finditer(text.lower()):
        name = match[1]
        if name in {"ст.", "ч.", "п."}:
            name = {"ст.": "статья", "ч.": "часть", "п.": "пункт"}[name]
        else:
            name = next(level for level in _LEVELS if name.startswith(level[:4]))
        yield f"{name} {match[2]}"


def _locator(block: Block, number: int, offset: int) -> str:
    """Указывает позицию в проверенном тексте без вымышленных страниц."""
    parts = [block.block_id]
    if block.page_number:
        parts.append(f"стр. {block.page_number}")
    if block.source_address:
        parts.append(block.source_address)
    return ", ".join([*parts, f"строка {number + 1}", f"символ {offset + 1}"])


def build(blocks: BinaryIO, provisions: dict[str, str]) -> list[Chunk]:
    """Связывает разделы, условия, ссылки и соседей в порядке чтения проверенного JSONL.

    Сохраняет только позиции связей. Чтение проверяет применимость каждой позиции отдельно.
    """
    chunks: list[Chunk] = []
    stack: dict[int, tuple[str, int]] = {}
    by_id: dict[str, int] = {}
    anchors = defaultdict(list)
    local_anchors = defaultdict(list)
    qualified = defaultdict(list)
    children = defaultdict(list)
    related = {}
    conditions = defaultdict(list)
    scopes = []
    for view in present(blocks):
        categories.validate_public(view.search)
        block = view.block
        original = index_text(block)
        if not original:
            continue
        digest = sha256(block.block_id.encode()).hexdigest()
        by_id[block.block_id] = len(chunks)
        related[block.block_id] = view.related
        lines = original.splitlines()
        table_header = ""
        if block.table:
            cells = [cell.text for cell in block.table.cells if cell.text]
            if "".join("".join(cells).split()) != "".join((block.raw_text or original).split()):
                lines[-1] += "\n" + " | ".join(cells)
        if block.table and len({provisions.get(f"{digest}:{n}") for n in range(len(lines))}) == 1:
            combined = "\n".join(lines)
            if _fits(view.search, 128) and _fits(combined, 128):
                lines = [combined]
            elif len(lines) > 1:
                labels = " | ".join(cell.text for cell in block.table.cells if cell.header)
                table_header = next(_pieces(labels or lines[0], 32))[1]
        for number, raw in enumerate(lines):
            line = raw.strip()
            if not line:
                continue
            source_id = f"{digest}:{number}"
            heading = _heading(line, block, 3 in stack and stack[3][0].startswith("Статья "))
            if heading:
                level, label = heading
                stack = {k: v for k, v in stack.items() if k < level}
                stack[level] = next(_pieces(label, 14))[1], len(chunks)
                anchors[label.lower()].append(len(chunks))
                if level in (4, 5) and 3 in stack:
                    qualified[label.lower(), stack[3][0].lower()].append(len(chunks))
            path = " / ".join(label for label, _ in stack.values())
            if table_header:
                path = " / ".join(filter(None, (path, table_header)))
            budget = _BUDGET - len(_TOKEN.findall(path))
            parents = tuple(pos for _, pos in reversed(stack.values()))
            scope = next((stack[k][1] for k in (3, 2, 1, 0) if k in stack), None)
            provision = provisions.get(source_id)
            if provision:
                scope = provision.partition(" пункт ")[0]
            if heading:
                local_anchors[scope, heading[1].lower()].append(len(chunks))
            parts = _pieces(line, budget)
            for offset, text in parts:
                pos = len(chunks)
                for parent in parents:
                    if parent != pos and len(children[parent]) < 64:
                        children[parent].append(pos)
                if _CONDITION.search(text) and len(conditions[scope]) < 64:
                    conditions[scope].append(pos)
                scopes.append(scope)
                search = view.search if len(lines) == 1 and text == line and _fits(view.search, budget) else text
                locator = _locator(block, number, offset + len(raw) - len(raw.lstrip()))
                chunks.append(
                    Chunk(text, f"{path}\n{search}" if path else search, path, block, source_id, locator, parents)
                )

    for i, chunk in enumerate(chunks):
        block = chunk.block
        links = list(chunk.links)
        if block.table:
            links.append(by_id[block.block_id])
        if block.parent_id in by_id:
            links.append(by_id[block.parent_id])
        links.extend(by_id[k] for k in related[block.block_id] if k in by_id)
        for point, article in _QUALIFIED.findall(chunk.text):
            targets = qualified.get((f"пункт {point}", f"статья {article}"), ())
            if not targets:
                targets = qualified.get((f"часть {point}", f"статья {article}"), ())
            if len(targets) == 1:
                links.append(targets[0])
        for name in _references(_QUALIFIED.sub("", chunk.text)):
            targets = anchors.get(name, ())
            if len(targets) == 1:
                links.append(targets[0])
            elif targets:
                local = local_anchors.get((scopes[i], name), ())
                if len(local) == 1:
                    links.append(local[0])
        links.extend(conditions[scopes[i]])
        links.extend(children.get(i, ()))
        links.extend((i - 1, i + 1))
        unique = dict.fromkeys(p for p in links if 0 <= p < len(chunks) and p != i)
        chunks[i] = replace(chunk, links=tuple(unique))
    return chunks


def markdown(text: str) -> list[str]:
    """Использует тот же бюджет и заголовки для прежней загрузки Markdown."""
    block = Block(block_id="markdown", reading_order=0, raw_text=text, source_address="markdown")
    return [chunk.search for chunk in build(BytesIO(block.model_dump_json().encode() + b"\n"), {})]
