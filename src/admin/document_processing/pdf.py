"""Описывает страницу документа с фиксированной пагинацией."""

from typing import Literal, Self

from pydantic import Field, model_validator

from .extraction import Method
from .layout import BoundingBox
from .models import Label, Ratio, Record
from .ocr import Retry


class ProblemArea(Record):
    """Указывает границы проблемного участка и причину замечания."""

    region: BoundingBox
    reason: Label


class Page(Record):
    """Хранит размеры в пунктах, ориентацию в градусах и результат анализа страницы."""

    number: int = Field(gt=0)
    width: float = Field(gt=0)
    height: float = Field(gt=0)
    orientation: int = Field(default=0, ge=0, le=270, multiple_of=90)
    content_type: Literal[
        "digital",
        "scanned",
        "mixed",
        "broken_text_layer",
        "outlined_text",
        "table",
        "image_only",
        "blank",
        "unreadable",
        "ambiguous",
    ]
    method: Method
    coverage: Ratio
    retries: tuple[Retry, ...] = ()
    problem_areas: tuple[ProblemArea, ...] = ()

    def check_bounds(self, region: BoundingBox) -> None:
        """Проверяет попадание области в границы страницы."""
        if region.right > self.width or region.bottom > self.height:
            raise ValueError("Область выходит за границы страницы")

    @model_validator(mode="after")
    def check_regions(self) -> Self:
        """Сверяет координаты повторных проходов и замечаний."""
        for retry in self.retries:
            if retry.region is not None:
                self.check_bounds(retry.region)
        for area in self.problem_areas:
            self.check_bounds(area.region)
        return self
