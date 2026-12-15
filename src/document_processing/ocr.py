"""Хранит дополнительные результаты распознавания страниц и областей."""

from .layout import BoundingBox
from .models import Label, Ratio, Record
from .preprocessing import Preparation


class Retry(Record):
    """Фиксирует повторный проход по области или всей странице."""

    engine: Label
    preparation: Preparation
    region: BoundingBox | None = None
    confidence: Ratio | None = None
    warning: Label | None = None
