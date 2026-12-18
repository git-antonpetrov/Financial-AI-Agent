"""Определяет типы и геометрию фрагментов документа."""

from typing import Literal, Self

from pydantic import Field, model_validator

from .models import Record

BlockType = Literal[
    "text", "heading", "section", "list_item", "table", "footnote", "image", "chart", "caption", "header", "footer"
]


class BoundingBox(Record):
    """Задаёт прямоугольник в пунктах от левого верхнего угла страницы."""

    left: float = Field(ge=0)
    top: float = Field(ge=0)
    right: float = Field(gt=0)
    bottom: float = Field(gt=0)

    @model_validator(mode="after")
    def check_area(self) -> Self:
        """Проверяет положительную площадь прямоугольника."""
        if self.left >= self.right or self.top >= self.bottom:
            raise ValueError("Пустая или перевёрнутая область страницы")
        return self
