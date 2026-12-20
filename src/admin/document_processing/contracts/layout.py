"""Определяет типы, геометрию фрагментов документа и структуру таблиц."""

from typing import Literal, Self

from pydantic import Field, model_validator

from .primitives import Record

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


class Cell(Record):
    """Указывает положение ячейки от нуля и её исходное значение."""

    row: int = Field(ge=0)
    column: int = Field(ge=0)
    text: str
    row_span: int = Field(default=1, ge=1)
    column_span: int = Field(default=1, ge=1)
    header: bool = False


class Table(Record):
    """Хранит размеры сетки и список ячеек, включая пустые и объединённые."""

    rows: int = Field(gt=0)
    columns: int = Field(gt=0)
    cells: tuple[Cell, ...]

    @model_validator(mode="after")
    def check_grid(self) -> Self:
        """Проверяет границы и пересечения без разворачивания объединённых ячеек в сетку."""
        active: list[Cell] = []
        for cell in sorted(self.cells, key=lambda item: item.row):
            if cell.row + cell.row_span > self.rows or cell.column + cell.column_span > self.columns:
                raise ValueError("Ячейка выходит за границы таблицы")
            active = [other for other in active if other.row + other.row_span > cell.row]
            if any(
                cell.column < other.column + other.column_span and other.column < cell.column + cell.column_span
                for other in active
            ):
                raise ValueError("Ячейки таблицы пересекаются")
            active.append(cell)
        return self
