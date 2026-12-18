"""Хранит дополнительные результаты распознавания страниц и областей."""

from .layout import BoundingBox
from .models import Label, Ratio, Record
from .preprocessing import Preparation

MIN_CONFIDENCE = 0.8


class Reading(Record):
    """Связывает выбранное чтение строки с растром и результатами перепроверки."""

    text: Label
    bounding_box: BoundingBox
    preparation: Preparation
    confidence: Ratio
    alternatives: tuple[Label, ...] = ()
    uncertain: bool = False


class Retry(Record):
    """Фиксирует повторный проход по области или всей странице."""

    engine: Label
    preparation: Preparation
    region: BoundingBox | None = None
    confidence: Ratio | None = None
    warning: Label | None = None
