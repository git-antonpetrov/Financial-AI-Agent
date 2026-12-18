"""Задаёт общий контракт результата для локальной и серверной обработки."""

from typing import Literal, Self

from pydantic import Field, field_validator, model_validator

from .correction import Correction
from .extraction import Source
from .hardware import ExecutionProfile
from .layout import BlockType, BoundingBox
from .models import Component, Digest, Label, Ratio, Record
from .ocr import Reading
from .pdf import Page
from .tables import Table


class Document(Source):
    """Описывает источник и состав обработки до чтения потока блоков."""

    schema_version: Literal[1] = 1
    document_id: Label
    pages: tuple[Page, ...] = ()
    algorithms: tuple[Component, ...] = ()
    models: tuple[Component, ...] = ()
    warnings: tuple[Label, ...] = ()
    execution: ExecutionProfile | None = None

    @field_validator("schema_version", mode="before")
    @classmethod
    def check_version_type(cls, value: object) -> object:
        """Исключает логические и дробные значения вместо целого номера версии."""
        if type(value) is not int:
            raise ValueError("Версия должна быть целым числом")
        return value

    @model_validator(mode="after")
    def check_pages(self) -> Self:
        """Проверяет нумерацию страниц от единицы без дублей и пропусков."""
        if any(page.number != expected for expected, page in enumerate(self.pages, 1)):
            raise ValueError("Нарушена последовательность страниц")
        return self


class Block(Record):
    """Сохраняет структуру, привязку к источнику и варианты текста в порядке чтения."""

    block_id: Label
    reading_order: int = Field(ge=0)
    block_type: BlockType = "text"
    parent_id: Label | None = None
    page_number: int | None = Field(default=None, gt=0)
    source_address: Label | None = None
    bounding_box: BoundingBox | None = None
    raw_text: str
    normalized_text: str | None = None
    corrected_text: str | None = None
    confidence: Ratio | None = None
    quality_flags: tuple[Label, ...] = ()
    corrections: tuple[Correction, ...] = ()
    table: Table | None = None
    # Отсутствие чтений сохраняет канонические байты и хеши документов без OCR.
    readings: tuple[Reading, ...] = Field(default=(), exclude_if=lambda value: not value)

    @model_validator(mode="after")
    def check_structure(self) -> Self:
        """Проверяет адрес блока и согласованность структурных полей."""
        if self.page_number is None and (self.source_address is None or self.bounding_box is not None):
            raise ValueError("Блоку без страницы нужен адрес источника без координат")
        if self.parent_id == self.block_id:
            raise ValueError("Блок не может быть собственным родителем")
        if (self.block_type == "table") != (self.table is not None):
            raise ValueError("Тип блока не согласован со структурой таблицы")
        box = self.bounding_box
        for reading in self.readings:
            line = reading.bounding_box
            if (
                not box
                or line.left < box.left
                or line.top < box.top
                or line.right > box.right
                or line.bottom > box.bottom
            ):
                raise ValueError("Строка OCR выходит за границы блока")
        return self

    @model_validator(mode="after")
    def check_corrections(self) -> Self:
        """Сверяет исправленный текст с последовательным применением журнала."""
        text = self.raw_text if self.normalized_text is None else self.normalized_text
        for correction in self.corrections:
            text = correction.replay(text)
        if self.corrected_text is not None or any(item.accepted for item in self.corrections):
            if text != self.corrected_text:
                raise ValueError("Исправленный текст не воспроизводится по журналу")
        return self


class Stage(Record):
    """Хранит состояние отдельного этапа обработки."""

    name: Label
    status: Literal["pending", "running", "completed", "skipped", "failed"]
    warnings: tuple[Label, ...] = ()


class Result(Record):
    """Завершает поток итоговым состоянием каждого заявленного этапа."""

    stages: tuple[Stage, ...] = Field(min_length=1)
    warnings: tuple[Label, ...] = ()

    @model_validator(mode="after")
    def check_unique_stages(self) -> Self:
        """Исключает противоречивые статусы одного этапа."""
        if len({stage.name for stage in self.stages}) != len(self.stages):
            raise ValueError("Повторный статус этапа")
        return self


class Checkpoint(Record):
    """Связывает позицию следующего блока с оригиналом и уже записанными данными."""

    document_id: Label
    original_sha256: Digest
    next_order: int = Field(ge=0)
    prefix_sha256: Digest
