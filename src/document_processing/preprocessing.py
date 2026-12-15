"""Фиксирует применённые преобразования растра."""

from pydantic import Field

from .models import Label, Record


class Preparation(Record):
    """Описывает разрешение и порядок фильтров для повторного прохода."""

    dpi: int = Field(gt=0)
    filters: tuple[Label, ...] = ()
