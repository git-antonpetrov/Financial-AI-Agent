"""Сопоставляет видимые штрихи и сетки на уменьшенном рендере с символами PDF."""

from dataclasses import dataclass, field
from math import ceil, floor, isfinite

import cv2
import numpy as np

from ...contracts import BoundingBox

_Rect = tuple[float, float, float, float]
_PixelRect = tuple[int, int, int, int]


@dataclass(frozen=True)
class Visual:
    """Хранит долю покрытых штрихов и области в пунктах от верхнего левого угла страницы."""

    blank: bool
    coverage: float
    missing: list[_Rect]
    tables: list[_Rect]
    glyphs: np.ndarray | None = field(default=None, repr=False, compare=False)

    def covers(self, region: BoundingBox, boxes: list[BoundingBox], width: float, height: float) -> bool:
        """Проверяет покрытие видимых штрихов объединением рамок ответа OCR."""
        if not boxes:
            return False
        if self.glyphs is None:
            return region in boxes
        rows, cols = self.glyphs.shape
        sx, sy = cols / width, rows / height
        x, y = round(region.left * sx), round(region.top * sy)
        crop = self.glyphs[y : round(region.bottom * sy), x : round(region.right * sx)]
        if not crop.size:
            return False
        rects = [(b.left - x / sx, b.top - y / sy, b.right - x / sx, b.bottom - y / sy) for b in boxes]
        covered = _mask(crop.shape, rects, sx, sy)
        return not cv2.countNonZero(cv2.subtract(crop, covered))

    def gaps(
        self, region: BoundingBox, boxes: list[BoundingBox], width: float, height: float
    ) -> tuple[list[BoundingBox], float]:
        """Группирует оставшиеся штрихи в строки и измеряет долю покрытых штрихов области."""
        if self.glyphs is None:
            return [region], 0.0
        rows, cols = self.glyphs.shape
        sx, sy = cols / width, rows / height
        x, y = round(region.left * sx), round(region.top * sy)
        crop = self.glyphs[y : round(region.bottom * sy), x : round(region.right * sx)]
        total = cv2.countNonZero(crop) if crop.size else 0
        if not total:
            return ([], 1.0) if boxes and crop.size else ([region], 0.0)
        rects = [(b.left - x / sx, b.top - y / sy, b.right - x / sx, b.bottom - y / sy) for b in boxes]
        missing = cv2.subtract(crop, _mask(crop.shape, rects, sx, sy))
        coverage = 1 - cv2.countNonZero(missing) / total
        kernel = np.ones((2 * round(2 * sy) + 1, 2 * round(5 * sx) + 1), np.uint8)
        contours, _ = cv2.findContours(cv2.dilate(missing, kernel), cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        if len(contours) > 256:
            contours = [cv2.findNonZero(missing)]
        gaps = [
            BoundingBox(
                left=max(region.left, (x + a) / sx),
                top=max(region.top, (y + b) / sy),
                right=min(region.right, (x + a + w) / sx),
                bottom=min(region.bottom, (y + b + h) / sy),
            )
            for a, b, w, h in map(cv2.boundingRect, contours)
        ]
        return sorted(gaps, key=lambda box: (box.top, box.left)), coverage


def _grids(ink: np.ndarray, sx: float, sy: float) -> tuple[np.ndarray, list[_PixelRect]]:
    """Выделяет связанные сетки минимум с двумя строками или двумя столбцами."""
    dx = min(ink.shape[1], max(9, round(18 * sx)))
    dy = min(ink.shape[0], max(9, round(16 * sy)))
    horizontal = cv2.morphologyEx(ink, cv2.MORPH_OPEN, np.ones((1, dx), np.uint8))
    vertical = cv2.morphologyEx(ink, cv2.MORPH_OPEN, np.ones((dy, 1), np.uint8))
    rules = cv2.bitwise_or(horizontal, vertical)
    joints = cv2.bitwise_and(horizontal, vertical)
    tables = []
    contours, _ = cv2.findContours(rules, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    for contour in contours:
        x, y, w, h = cv2.boundingRect(contour)
        if w < 18 * sx or h < 16 * sy:
            continue
        corners = joints[y : y + h, x : x + w]
        if cv2.connectedComponents(corners)[0] - 1 >= 6:
            tables.append((x, y, x + w, y + h))
    return cv2.subtract(ink, rules), sorted(tables, key=lambda box: (box[1], box[0]))


def _mask(shape: tuple[int, int], regions: list[_Rect], sx: float, sy: float) -> np.ndarray:
    """Переносит геометрию PDF на растр с допуском в один пиксель для сглаживания."""
    mask = np.zeros(shape, np.uint8)
    for left, top, right, bottom in regions:
        x0, y0 = max(0, floor(left * sx) - 1), max(0, floor(top * sy) - 1)
        x1, y1 = min(shape[1], ceil(right * sx) + 1), min(shape[0], ceil(bottom * sy) + 1)
        if x1 > x0 and y1 > y0:
            mask[y0:y1, x0:x1] = 255
    return mask


def _glyphs(strokes: np.ndarray, sx: float, sy: float) -> np.ndarray:
    """Исключает одиночный шум и крупные сплошные заливки из оценки покрытия букв."""
    count, labels, stats, _ = cv2.connectedComponentsWithStats(strokes)
    if count > 250_000:
        raise ValueError("Слишком много компонент на рендере PDF.")
    width, height, area = stats[:, 2], stats[:, 3], stats[:, 4]
    selected = (height >= max(2, round(1.5 * sy))) & (area >= 3)
    selected &= (width <= 110 * sx) & (height <= 75 * sy)
    selected &= (area < 0.95 * width * height) | (width < 6 * sx)
    selected[0] = False
    return selected.astype(np.uint8)[labels] * 255


def analyze(gray: np.ndarray, width: float, height: float, boxes: list[_Rect], images: list[_Rect]) -> Visual:
    """Находит строки и таблицы, для которых недостаточно цифрового текстового слоя."""
    if gray.ndim != 2 or gray.dtype != np.uint8 or not 0 < gray.size <= 16_000_000:
        raise ValueError("Нужен ограниченный одноканальный рендер PDF.")
    if not all(isfinite(v) and v > 0 for v in (width, height)):
        raise ValueError("Неверные размеры страницы PDF.")
    rows, cols = gray.shape
    sx, sy = cols / width, rows / height
    if gray.min() == 255:
        return Visual(True, 1.0 if not boxes else 0.0, [], [])

    # Адаптивный порог сохраняет бледные строки рядом с насыщенными линиями сетки.
    ink = cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_MEAN_C, cv2.THRESH_BINARY_INV, 31, 5)
    strokes, grids = _grids(ink, sx, sy)
    glyphs = _glyphs(strokes, sx, sy)
    missing = cv2.bitwise_and(glyphs, cv2.bitwise_not(_mask(gray.shape, boxes, sx, sy)))
    total = cv2.countNonZero(glyphs)
    coverage = 1.0 - cv2.countNonZero(missing) / total if total else 0.0
    regions = []
    raster = _mask(gray.shape, images, sx, sy)
    for grid in grids:
        x, y, right, bottom = grid
        area = np.s_[y:bottom, x:right]
        if cv2.countNonZero(missing[area]) or (not cv2.countNonZero(glyphs[area]) and cv2.countNonZero(raster[area])):
            regions.append(grid)
            missing[area] = 0

    # Объединение оставшихся символов работает по строкам, не захватывая всю страницу.
    dx = max(1, min(cols, round(5 * sx)))
    dy = max(1, min(rows, round(1.5 * sy)))
    lines = cv2.dilate(missing, np.ones((2 * dy + 1, 2 * dx + 1), np.uint8))
    contours, _ = cv2.findContours(lines, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    for contour in contours:
        x, y, w, h = cv2.boundingRect(contour)
        regions.append((x, y, x + w, y + h))

    def points(box: _PixelRect) -> _Rect:
        x, y, right, bottom = box
        return x / sx, y / sy, min(width, right / sx), min(height, bottom / sy)

    regions.sort(key=lambda box: (box[1], box[0]))
    return Visual(False, coverage, list(map(points, regions)), list(map(points, grids)), glyphs)
