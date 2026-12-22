"""Готовит рабочую копию растра и переводит координаты OCR обратно в оригинал."""

from dataclasses import dataclass

import cv2
import numpy as np
from numpy.typing import NDArray

Image = NDArray[np.uint8]
Box = tuple[int, int, int, int]
_MAX_PIXELS = 16_000_000


@dataclass(frozen=True)
class Prepared:
    """Хранит растр, историю фильтров и обратное геометрическое преобразование."""

    image: Image
    filters: tuple[str, ...]
    _inverse: NDArray[np.float64]
    _offset: NDArray[np.float32]
    _size: tuple[int, int]

    def original(self, box: Box) -> Box:
        """Охватывает проекции границ блока с учётом изгиба строк."""
        left, top, right, bottom = box
        height, width = self.image.shape[:2]
        if not (0 <= left < right <= width and 0 <= top < bottom <= height):
            raise ValueError("Рамка OCR выходит за пределы растра.")
        x = np.arange(left, right + 1, dtype=np.float64)
        dy = self._offset[left : right + 1]
        points = np.column_stack((np.tile(x, 2), np.concatenate((top + dy, bottom + dy))))
        mapped = cv2.perspectiveTransform(points[None], self._inverse)[0]
        w, h = self._size
        x1, y1 = np.clip(np.floor(mapped.min(axis=0)), 0, (w - 1, h - 1)).astype(int)
        x2, y2 = np.clip(np.ceil(mapped.max(axis=0)), (x1 + 1, y1 + 1), (w, h)).astype(int)
        return int(x1), int(y1), int(x2), int(y2)


def _perspective(mask: Image):
    """Ищет крупный светлый лист на тёмном фоне, сохраняя поля за его границей."""
    h, w = mask.shape
    contours, _ = cv2.findContours(cv2.bitwise_not(mask), cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    if not contours:
        return None
    outline = max(contours, key=cv2.contourArea)
    quad = cv2.approxPolyDP(outline, 0.015 * cv2.arcLength(outline, True), True)
    if len(quad) != 4 or not cv2.isContourConvex(quad) or cv2.contourArea(quad) < w * h * 0.5:
        return None
    points = quad[:, 0].astype(np.float32) / (w, h)
    if points.min() < 0.005 or points.max() > 0.995:
        return None
    corners = np.float32([[0, 0], [1, 0], [1, 1], [0, 1]])
    source = np.float32([points[np.argmin(np.linalg.norm(points - c, axis=1))] for c in corners])
    if np.max(np.abs(source - corners)) > 0.27:
        return None
    distortion = np.linalg.norm(source[0] + source[2] - source[1] - source[3])
    if not 0.018 < distortion < 0.24:
        return None
    return cv2.getPerspectiveTransform(source, corners)


def _skew(mask: Image) -> float:
    """Принимает наклон только при согласии нескольких длинных строк."""
    width = mask.shape[1]
    joined = cv2.dilate(mask, np.ones((2, max(4, width // 80)), np.uint8))
    lines = cv2.HoughLinesP(
        joined, 1, np.pi / 360, max(25, width // 9), minLineLength=max(30, width // 4), maxLineGap=max(4, width // 50)
    )
    if lines is None:
        return 0
    x1, y1, x2, y2 = lines[:, 0].T
    angles = np.degrees(np.arctan2(y2 - y1, x2 - x1))
    near = angles[np.abs(angles) < 12]
    if len(near) < 3:
        return 0
    angle = float(np.median(near))
    return angle if abs(angle) >= 0.7 and np.median(np.abs(near - angle)) <= 1 else 0


def _bend(mask: Image) -> float:
    """Оценивает общий прогиб по нескольким длинным линиям одной кривизны."""
    h, w = mask.shape
    contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_NONE)
    offsets = []
    for contour in contours:
        x, _, width, height = cv2.boundingRect(contour)
        if width < 0.75 * w or not 3 < height < 0.12 * h:
            continue
        xs, ys = contour[:, 0].T
        centers = np.bincount(xs, weights=ys)[x : x + width] / np.bincount(xs)[x : x + width]
        axis = np.linspace(-1, 1, width)
        fit = np.polyfit(axis, centers, 2)
        if abs(fit[1]) < 2 and np.std(centers - np.polyval(fit, axis)) < 1.2:
            offsets.append(fit[0] * (w / width) ** 2)
    if len(offsets) < 2 or np.ptp(offsets) > 2:
        return 0
    return float(np.mean(offsets)) if abs(np.mean(offsets)) > 2 else 0


def _geometry(mask: Image, size: tuple[int, int], scale: float, filters: list[str]):
    """Строит преобразование без обрезки углов исходной области."""
    w, h = size
    matrix = _perspective(mask)
    bend = 0
    if matrix is not None:
        filters.append("perspective")
        matrix = np.diag([w, h, 1]) @ matrix @ np.diag([1 / w, 1 / h, 1])
    else:
        angle = _skew(mask)
        matrix = np.eye(3)
        if angle:
            matrix[:2] = cv2.getRotationMatrix2D((w / 2, h / 2), angle, 1)
            filters.append(f"deskew:{angle:.2f}")
        else:
            bend = _bend(mask) * h / mask.shape[0]
            if bend:
                filters.append(f"dewarp:{bend:.2f}")
    corners = np.float64([[[0, 0], [w, 0], [w, h], [0, h]]])
    transformed = cv2.perspectiveTransform(corners, matrix)[0]
    origin = transformed.min(axis=0)
    extent = transformed.max(axis=0) - origin
    extent[1] += abs(bend)
    ratio = min(scale, np.sqrt(_MAX_PIXELS / extent.prod()), 32000 / extent.max())
    if ratio < 1:
        return np.eye(3), size, np.zeros(w + 1, np.float32)
    if ratio > 1:
        filters.append(f"scale:{ratio:.3f}")
    correction = np.diag([ratio, ratio, 1.0])
    correction[:2, 2] = -origin * ratio
    width, height = map(int, np.ceil(extent * ratio))
    dy = np.linspace(-1, 1, width + 1, dtype=np.float32) ** 2 * np.float32(bend * ratio)
    dy -= dy.max()
    return correction @ matrix, (width, height), dy


def _tone(gray: Image, preview: Image, filters: list[str]) -> Image:
    """Выравнивает освещение и ограничивает подавление шума вблизи тонких знаков."""
    background = cv2.morphologyEx(preview, cv2.MORPH_CLOSE, np.ones((21, 21), np.uint8))
    if np.percentile(background, 95) - np.percentile(background, 5) > 28:
        field = cv2.resize(cv2.GaussianBlur(background, (31, 31), 0), gray.shape[::-1])
        gray = cv2.divide(gray, np.maximum(field, 100), scale=240)
        filters.append("illumination")
    residual = cv2.absdiff(preview, cv2.medianBlur(preview, 3))
    if np.median(residual) >= 4:
        gray = cv2.bilateralFilter(gray, 5, 15, 2)
        filters.append("bilateral")
    if np.percentile(preview, 99) - np.percentile(preview, 1) < 110:
        gray = cv2.createCLAHE(clipLimit=2).apply(gray)
        filters.append("clahe")
    return gray


def prepare(image: Image) -> Prepared:
    """Создаёт обратимую по координатам копию и сохраняет мелкие тёмные компоненты."""
    if image.dtype != np.uint8 or image.ndim != 3 or image.shape[2] != 3 or not image.size:
        raise ValueError("Для OCR нужен непустой растр BGR uint8.")
    h, w = image.shape[:2]
    if max(w, h) > 32000 or w * h > 50_000_000:
        raise ValueError("Слишком большой растр для подготовки OCR.")
    identity = Prepared(image, (), np.eye(3), np.zeros(w + 1, np.float32), (w, h))
    if min(w, h) < 8 or w * h > _MAX_PIXELS:
        return identity
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    factor = min(1, 1400 / max(h, w))
    preview = cv2.resize(gray, (max(1, round(w * factor)), max(1, round(h * factor))), interpolation=cv2.INTER_AREA)
    if np.ptp(preview) < 5:
        return identity
    mask = cv2.threshold(preview, 0, 255, cv2.THRESH_BINARY_INV | cv2.THRESH_OTSU)[1]
    local = cv2.adaptiveThreshold(preview, 255, cv2.ADAPTIVE_THRESH_MEAN_C, cv2.THRESH_BINARY_INV, 21, 30)
    contours, _ = cv2.findContours(local, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    heights = [cv2.boundingRect(c)[3] for c in contours if len(c) >= 4 and cv2.boundingRect(c)[3] >= 4]
    small = len(heights) >= 3 and np.median(heights) / factor < 17
    filters = []
    matrix, size, dy = _geometry(mask, (w, h), 2 if small else 1, filters)
    if size == (w, h) and np.array_equal(matrix, np.eye(3)) and not dy.any():
        filters.clear()
    work = _tone(gray, preview, filters)
    if not filters:
        return identity
    # Восстанавливает штрихи, потерявшие локальный контраст после коррекции освещения.
    if work is not gray:
        ink = cv2.subtract(cv2.dilate(gray, np.ones((7, 7), np.uint8)), gray)
        limit = cv2.subtract(cv2.dilate(work, np.ones((7, 7), np.uint8)), ink)
        work = cv2.min(work, limit)
    if dy.any():
        x = np.arange(size[0], dtype=np.float32)
        y = np.arange(size[1], dtype=np.float32)[:, None] + dy[None, :-1]
        x /= matrix[0, 0]
        y /= matrix[1, 1]
        work = cv2.remap(work, np.broadcast_to(x, y.shape), y, cv2.INTER_CUBIC, borderValue=255)
    elif not np.array_equal(matrix, np.eye(3)):
        work = cv2.warpPerspective(work, matrix, size, flags=cv2.INTER_CUBIC, borderValue=255)
    return Prepared(cv2.cvtColor(work, cv2.COLOR_GRAY2BGR), tuple(filters), np.linalg.inv(matrix), dy, (w, h))
