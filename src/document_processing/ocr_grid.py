"""Сопоставляет границы прямоугольной сетки с детекцией ячеек PP-Structure."""

from statistics import median

import cv2
import numpy as np

Box = tuple[int, int, int, int]


def _rules(gray: np.ndarray) -> list[int]:
    """Находит середины сплошных линеек, не принимая за линейку сам текст."""
    indices = np.flatnonzero((gray < 170).mean(axis=0) > 0.65)
    if not indices.size:
        return []
    return [round(float(group.mean())) for group in np.split(indices, np.where(np.diff(indices) > 3)[0] + 1)]


def _centers(intervals: list[tuple[int, int]]) -> list[int]:
    """Объединяет смещённые центры ячеек одной строки или колонки."""
    step = median(end - start for start, end in intervals) * 0.45
    groups = []
    for center in sorted((start + end) // 2 for start, end in intervals):
        if not groups or center - groups[-1][0] > step:
            groups.append([])
        groups[-1].append(center)
    return [round(median(g)) for g in groups]


def _bounds(centers: list[int], end: int) -> list[int]:
    """Проводит границы посередине между соседними центрами."""
    return [0, *((a + b) // 2 for a, b in zip(centers, centers[1:])), end]


def grid(image: np.ndarray, cells: list[Box]) -> tuple[list[int], list[int]]:
    """Сверяет регулярную сетку с моделью и отказывает при неопределённой структуре."""
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    x, y = _rules(gray), _rules(gray.T)
    if len(x) >= 2 and len(y) >= 2 and len(x) * len(y) > 4:
        if cells:
            # Объединение нескольких явных ячеек в одном прогнозе не меняет видимые линейки.
            hits = sum(x[0] <= (a + c) / 2 <= x[-1] and y[0] <= (b + d) / 2 <= y[-1] for a, b, c, d in cells)
            if not hits:
                raise ValueError("Сетка и детектор ячеек не согласуются")
    elif len(cells) >= 2:
        cols = _centers([(a, c) for a, _, c, _ in cells])
        rows = _centers([(b, d) for _, b, _, d in cells])
        x, y = _bounds(cols, gray.shape[1]), _bounds(rows, gray.shape[0])
        locations = {
            (int(np.searchsorted(x, (a + c) / 2)), int(np.searchsorted(y, (b + d) / 2))) for a, b, c, d in cells
        }
        if len(locations) != len(cells) or len(cols) * len(rows) != len(cells):
            raise ValueError("Неоднозначные координаты ячеек")
    else:
        raise ValueError("Не удалось подтвердить сетку")
    if (len(x) - 1) * (len(y) - 1) > 2048:
        raise ValueError("Превышен предел ячеек OCR")
    return x, y
