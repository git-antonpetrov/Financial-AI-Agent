"""Сопоставляет локальные границы ячеек с детекцией PP-Structure."""

from dataclasses import dataclass
from statistics import median

import cv2
import numpy as np

Box = tuple[int, int, int, int]


@dataclass(frozen=True)
class Grid:
    """Хранит границы в пикселях и полуоткрытые диапазоны столбцов и строк."""

    xs: list[int]
    ys: list[int]
    spans: list[Box]


def _rules(mask: np.ndarray) -> list[int]:
    """Выделяет и частичные линии между объединёнными ячейками."""
    length = max(12, mask.shape[0] // 6)
    lines = cv2.morphologyEx(mask, cv2.MORPH_OPEN, np.ones((length, 1), np.uint8))
    indices = np.flatnonzero(lines.sum(axis=0) >= length)
    if not indices.size:
        return []
    return [round(float(group.mean())) for group in np.split(indices, np.where(np.diff(indices) > 3)[0] + 1)]


def _separator(mask: np.ndarray, start: int, end: int, position: int) -> bool:
    """Не принимает единичную точку пересечения линеек за целую границу."""
    inset = min(5, (end - start) // 4)
    strip = mask[start + inset : end - inset, max(0, position - 2) : position + 3]
    fraction = strip.any(axis=1).mean()
    if 0.25 < fraction < 0.65:
        raise ValueError("Неоднозначная граница ячеек")
    return fraction >= 0.65


def _ruled(mask: np.ndarray, xs: list[int], ys: list[int]) -> list[Box]:
    """Склеивает смежные сегменты лишь при прямоугольном объединении."""
    spans = []
    above = {}
    for row, (top, bottom) in enumerate(zip(ys, ys[1:])):
        cuts = [0, *(i for i, x in enumerate(xs[1:-1], 1) if _separator(mask, top, bottom, x)), len(xs) - 1]
        current = {}
        for first, last in zip(cuts, cuts[1:]):
            closed = [_separator(mask.T, xs[i], xs[i + 1], top) for i in range(first, last)] if row else [True]
            if all(closed):
                current[first, last] = len(spans)
                spans.append((first, row, last, row + 1))
            elif not any(closed) and (first, last) in above:
                index = above[first, last]
                current[first, last] = index
                spans[index] = (first, spans[index][1], last, row + 1)
            else:
                raise ValueError("Непрямоугольное объединение ячеек")
        above = current
    return spans


def _axis(intervals: list[tuple[int, int]], size: int) -> tuple[list[int], list[tuple[int, int]]]:
    """Группирует координаты начала ячеек, учитывая пустые поля между колонками."""
    tolerance = max(2, median(b - a for a, b in intervals) * 0.18)
    starts = []
    for a, b in sorted(intervals):
        if not 0 <= a < b <= size:
            raise ValueError("Границы ячейки вне растра")
        if not starts or a - starts[-1] > tolerance:
            starts.append(a)
    edges = [0]
    for x in starts[1:]:
        previous = max((b for a, b in intervals if a < x - tolerance and b <= x + tolerance), default=None)
        if previous is None:
            raise ValueError("Не подтверждена граница ячеек")
        edges.append(min(x, (x + previous) // 2))
    edges.append(size)
    ranges = []
    ends = {}
    for a, b in intervals:
        first = min(range(len(starts)), key=lambda i: abs(starts[i] - a))
        last = first + 1
        while last < len(starts) and b > starts[last] + tolerance:
            last += 1
        if abs(ends.setdefault(last, b) - b) > tolerance:
            raise ValueError("Не согласованы конечные границы ячеек")
        ranges.append((first, last))
    return edges, ranges


def grid(image: np.ndarray, cells: list[Box]) -> Grid:
    """Проверяет число слотов и точное покрытие таблицы без наложений."""
    mask = (cv2.cvtColor(image, cv2.COLOR_BGR2GRAY) < 170).astype(np.uint8)
    xs, ys = _rules(mask), _rules(mask.T)
    ruled = len(xs) >= 2 and len(ys) >= 2 and len(xs) * len(ys) > 4
    if not ruled:
        if not 2 <= len(cells) <= 2048:
            raise ValueError("Не удалось подтвердить сетку")
        xs, cols = _axis([(a, c) for a, _, c, _ in cells], mask.shape[1])
        ys, rows = _axis([(b, d) for _, b, _, d in cells], mask.shape[0])
    if (len(xs) - 1) * (len(ys) - 1) > 2048:
        raise ValueError("Превышен предел ячеек OCR")
    if ruled:
        if cells and not any(xs[0] <= (a + c) / 2 <= xs[-1] and ys[0] <= (b + d) / 2 <= ys[-1] for a, b, c, d in cells):
            raise ValueError("Сетка и детектор ячеек не согласуются")
        spans = _ruled(mask, xs, ys)
    else:
        spans = [(a, b, c, d) for (a, c), (b, d) in zip(cols, rows, strict=True)]
    covered = np.zeros((len(ys) - 1, len(xs) - 1), bool)
    for a, b, c, d in spans:
        if covered[b:d, a:c].any():
            raise ValueError("Пересечение ячеек")
        covered[b:d, a:c] = True
    if not covered.all() or len(spans) < 2:
        raise ValueError("Не подтверждена полнота сетки")
    return Grid(xs, ys, sorted(spans, key=lambda box: (box[1], box[0])))
