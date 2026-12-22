"""Описывает результаты подготовки растра, OCR, анализа страниц PDF и коррекции текста."""

from typing import Literal, Self

from pydantic import Field, model_validator

from .layout import BoundingBox
from .primitives import Label, Method, Ratio, Record

MIN_CONFIDENCE = 0.8
GAP_MARKER = "[Нераспознанная область]"


class Preparation(Record):
    """Описывает разрешение и порядок фильтров для повторного прохода."""

    dpi: int = Field(gt=0)
    filters: tuple[Label, ...] = ()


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


class Correction(Record):
    """Хранит предложение и позицию в символах до применения этой правки."""

    offset: int = Field(ge=0)
    original: str
    replacement: str
    method: Label
    accepted: bool

    def replay(self, text: str) -> str:
        """Сверяет указанный фрагмент и воспроизводит только принятую замену."""
        end = self.offset + len(self.original)
        if end > len(text) or text[self.offset : end] != self.original:
            raise ValueError("Журнал исправлений расходится с текстом")
        if not self.accepted:
            return text
        return text[: self.offset] + self.replacement + text[end:]
