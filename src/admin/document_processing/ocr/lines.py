"""Сравнивает чтения исходного и подготовленного растра без исправления текста."""

from dataclasses import dataclass, replace
import re
from typing import Protocol, TypeAlias

import cv2
import numpy as np

from ..contracts import MIN_CONFIDENCE
from .preparation import prepare

Box: TypeAlias = tuple[int, int, int, int]
Reading: TypeAlias = tuple[Box, str, float]
_CRITICAL = re.compile(r"\d+(?:[.,:/-]\d+)*|[⁰¹²³⁴⁵⁶⁷⁸⁹%‰№§*+−–-]|\b(?:не|нет|ни|без|ст|стать\w*)\b", re.I)
_PUNCTUATION = re.compile(r"[.,:;!?%‰⁰¹²³⁴⁵⁶⁷⁸⁹*]")


class Engine(Protocol):
    """Задаёт контракт чтения прямоугольных областей BGR в пикселях."""

    def lines(self, image: np.ndarray) -> list[Reading]:
        """Возвращает рамки, текст и уверенность."""
        ...


@dataclass(frozen=True)
class Line:
    """Хранит координаты исходного растра и варианты прочтения строки."""

    box: Box
    text: str
    confidence: float
    filters: tuple[str, ...] = ()
    alternatives: tuple[str, ...] = ()
    uncertain: bool = False


def _quality(raw: list[Reading]) -> float:
    """Взвешивает уверенность по длине, снижая вклад вертикальных рамок."""
    return sum(
        len(text.strip()) * max(0, score - 0.5) ** 2 * (0.3 if y2 - y1 > 2 * (x2 - x1) else 1)
        for (x1, y1, x2, y2), text, score in raw
    )


def orient(engine: Engine, image: np.ndarray) -> tuple[np.ndarray, int, list[Reading]]:
    """При сомнительном чтении проверяет повороты на четверть оборота против часовой стрелки."""
    raw = engine.lines(image)
    best = image, 0, raw
    if raw and all(score >= 0.94 and x2 - x1 >= y2 - y1 for (x1, y1, x2, y2), _, score in raw):
        return best
    quality = _quality(raw)
    for turns in (2, 1, 3):
        rotated = np.ascontiguousarray(np.rot90(image, turns))
        result = engine.lines(rotated)
        candidate = _quality(result)
        if candidate > quality:
            quality, best = candidate, (rotated, turns, result)
    return best


def restore(box: Box, turns: int, width: int, height: int) -> Box:
    """Переводит полуоткрытую рамку в пиксели до поворота."""
    left, top, right, bottom = box
    return (
        box,
        (width - bottom, left, width - top, right),
        (width - right, height - bottom, width - left, height - top),
        (top, height - right, bottom, height - left),
    )[turns]


def _overlap(a: Box, b: Box) -> float:
    """Сравнивает площадь пересечения с большей рамкой, исключая части длинной строки."""
    w = max(0, min(a[2], b[2]) - max(a[0], b[0]))
    h = max(0, min(a[3], b[3]) - max(a[1], b[1]))
    return w * h / max(1, (a[2] - a[0]) * (a[3] - a[1]), (b[2] - b[0]) * (b[3] - b[1]))


def _retry(engine: Engine, image: np.ndarray, box: Box) -> list[Reading]:
    """Проверяет строку на увеличенном исходном фрагменте, исключая соседние строки."""
    x, y, right, bottom = box
    height, width = image.shape[:2]
    left, top = max(0, x - 4), max(0, y - 4)
    crop = image[top : min(height, bottom + 4), left : min(width, right + 4)]
    scale = min(2, 4096 / max(crop.shape[:2]))
    view = cv2.resize(crop, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
    target = tuple(round(v * scale) for v in (x - left, y - top, right - left, bottom - top))
    recognize = getattr(engine, "recognize_line", None)
    if recognize is not None:
        text, score = recognize(view)
        if text.strip():
            return [(target, text, score)]
    return [entry for entry in engine.lines(view) if entry[1].strip() and _overlap(target, entry[0]) >= 0.45]


def _select(box: Box, variants: list[Reading], filters: tuple[str, ...]) -> Line:
    """Оставляет исходное чтение при расхождении значимых символов и отмечает сомнение."""
    _, original, confidence = variants[0]
    critical = _CRITICAL.findall(original.lower())
    conflict = any(
        _CRITICAL.findall(text.lower()) != critical
        or (critical and text.split() != original.split())
        or _PUNCTUATION.findall(text) != _PUNCTUATION.findall(original)
        for _, text, _ in variants[1:]
    )
    _, selected, confidence = variants[0] if conflict else max(variants, key=lambda variant: variant[2])
    alternatives = tuple(dict.fromkeys(text for _, text, _ in variants if text != selected))
    confirmed = sum(score >= MIN_CONFIDENCE for _, _, score in variants) >= 2
    uncertain = conflict or confidence < MIN_CONFIDENCE or bool(critical and not confirmed)
    return Line(box, selected, confidence, filters, alternatives, uncertain)


def read_lines(engine: Engine, image: np.ndarray, *, raw: list[Reading] | None = None) -> list[Line]:
    """Читает строки с привязкой к переданному растру, принимая готовый проход для ориентированной страницы."""
    turns = 0
    source_height, source_width = image.shape[:2]
    if raw is None:
        image, turns, raw = orient(engine, image)
    prepared = prepare(image)
    groups = [[entry] for entry in raw if entry[1].strip()]
    if prepared.filters:
        for box, text, score in engine.lines(prepared.image):
            if not text.strip():
                continue
            original = prepared.original(box)
            match = max(groups, key=lambda group: _overlap(group[0][0], original), default=None)
            if match is None or _overlap(match[0][0], original) < 0.45:
                groups.append([(original, text, score)])
            else:
                match.append((original, text, score))
    output = []
    for variants in groups:
        box, text, confidence = variants[0]
        fragmented = len(variants) > 2
        filters = tuple(prepared.filters)
        if confidence < 0.92 or _CRITICAL.search(text) or any(entry[1] != text for entry in variants):
            variants.extend(_retry(engine, image, box))
            filters += ("crop_resize",)
        line = _select(box, variants, filters)
        if fragmented:
            alternatives = tuple(dict.fromkeys(value for _, value, _ in variants if value != text))
            line = Line(box, text, confidence, filters, alternatives, uncertain=True)
        if turns:
            line = replace(
                line,
                box=restore(box, turns, source_width, source_height),
                filters=(f"rotate_ccw_{turns * 90}", *filters),
            )
        output.append(line)
    return output
