"""Восстанавливает структуру цифровых PDF по линиям и выравниванию текста."""

from collections.abc import Iterator
import re

from ...contracts import Cell, Table

Rect = tuple[float, float, float, float]
Grid = tuple[Rect, Table, str]
_NUMBER = re.compile(r"^[+−–-]?\d[\d\s.,]*(?:%|₽|руб\.?)?$", re.I)


def _grid(rect: Rect, rows: int, columns: int, cells: list[Cell]) -> Grid:
    """Выделяет шапку с группами колонок и сохраняет пустые позиции в плоском тексте."""
    matrix = [[""] * columns for _ in range(rows)]
    for cell in cells:
        matrix[cell.row][cell.column] = cell.text
    head = 0
    if rows > 1 and any(c.isalpha() for value in matrix[0] for c in value):
        if not any(_NUMBER.fullmatch(value) for value in matrix[0]):
            head = 1
            for cell in cells:
                if cell.row >= head or head >= rows - 1:
                    break
                if cell.column_span > 1 and cell.text and not _NUMBER.fullmatch(cell.text):
                    following = cell.row + cell.row_span
                    if following < rows - 1 and not any(_NUMBER.fullmatch(v) for v in matrix[following]):
                        head = max(head, following + 1)
                if cell.row_span > 1 and cell.row + cell.row_span < rows:
                    head = max(head, cell.row + cell.row_span)
    table = Table(
        rows=rows,
        columns=columns,
        cells=tuple(cell.model_copy(update={"header": True}) if cell.row < head else cell for cell in cells),
    )
    return rect, table, "\n".join("\t".join(row) for row in matrix)


def ruled(found) -> Grid | None:
    """Отличает объединённую ячейку от пустой по её реальным границам."""
    xs = sorted({x for a, _, b, _ in found.cells for x in (a, b)})
    ys = sorted({y for _, a, _, b in found.cells for y in (a, b)})
    rows, columns = len(ys) - 1, len(xs) - 1
    if rows * columns > 100_000:
        raise OverflowError
    if rows < 1 or columns < 1:
        return None
    col = {x: i for i, x in enumerate(xs)}
    row = {y: i for i, y in enumerate(ys)}
    cells = []
    for band, values in zip(found.rows, found.extract(), strict=True):
        for bbox, value in zip(band.cells, values, strict=True):
            if bbox is None:
                continue
            a, b, c, d = bbox
            cells.append(
                Cell(row=row[b], column=col[a], row_span=row[d] - row[b], column_span=col[c] - col[a], text=value or "")
            )
    # Неполный контур не даёт права удалить текст из непокрытой части прямоугольника.
    if sum(c.row_span * c.column_span for c in cells) != rows * columns:
        return None
    return _grid(found.bbox, rows, columns, cells)


def _aligned(lines: list[list[dict]]) -> Grid | None:
    """Проверяет геометрию и устойчивый столбец значений, чтобы не склеить колонки прозы."""
    if len(lines) < 3:
        return None
    anchors = max(lines, key=len)
    if len(anchors) > 64 or len(anchors) < 2 or len(lines) * len(anchors) > 100_000:
        return None
    values = {}
    numeric = [0] * len(anchors)
    for row, line in enumerate(lines):
        for word in line:
            distances = [min(abs(word["x0"] - a["x0"]), abs(word["x1"] - a["x1"])) for a in anchors]
            index = distances.index(min(distances))
            if distances[index] > 6 or (row, index) in values:
                return None
            values[row, index] = word["text"]
            numeric[index] += bool(_NUMBER.fullmatch(word["text"]))
    if max(numeric[1:]) < max(2, len(lines) // 2):
        return None
    cells = [Cell(row=i, column=j, text=values.get((i, j), "")) for i in range(len(lines)) for j in range(len(anchors))]
    words = [word for line in lines for word in line]
    rect = (
        min(w["x0"] for w in words),
        min(w["top"] for w in words),
        max(w["x1"] for w in words),
        max(w["bottom"] for w in words),
    )
    return _grid(rect, len(lines), len(anchors), cells)


def borderless(page, occupied: list[Rect]) -> Iterator[Grid]:
    """Ищет соседние строки без линеек и оставляет неподтверждённые группы обычным текстом."""
    words = sorted(page.extract_words(), key=lambda w: w["top"])
    lines = []
    for word in words:
        if not lines or word["top"] - lines[-1][0]["top"] > 3:
            lines.append([])
        lines[-1].append(word)
    group = []
    for line in lines:
        parts = []
        for word in sorted(line, key=lambda w: w["x0"]):
            if parts and word["x0"] - parts[-1]["x1"] < max(10, word["height"]):
                parts[-1]["text"] += " " + word["text"]
                parts[-1]["x1"] = word["x1"]
            else:
                parts.append(word.copy())
        if group and (len(parts) < 2 or parts[0]["top"] - group[-1][0]["bottom"] > 2.5 * parts[0]["height"]):
            candidate = _aligned(group)
            if candidate and not _overlaps(candidate[0], occupied):
                yield candidate
            group = []
        if len(parts) >= 2:
            group.append(parts)
    candidate = _aligned(group)
    if candidate and not _overlaps(candidate[0], occupied):
        yield candidate


def _overlaps(rect: Rect, occupied: list[Rect]) -> bool:
    a, b, c, d = rect
    return any(a < r and c > x and b < s and d > y for x, y, r, s in occupied)
