"""Описывает структуру таблицы в составе блока."""

from typing import Self

from pydantic import Field, model_validator

from .models import Record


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
