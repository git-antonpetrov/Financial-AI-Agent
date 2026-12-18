"""Определяет происхождение извлечённых данных."""

from typing import Annotated, Literal

from pydantic import Field

from .models import Digest, Label, Record

Method = Literal["native", "ocr", "mixed", "none"]


class Source(Record):
    """Связывает результат с байтами оригинала независимо от расширения имени."""

    original_sha256: Digest
    filename: Annotated[Label, Field(pattern=r"^[^/\\:\x00\r\n]*[^/\\:\x00\r\n. ]$")]
    actual_format: Annotated[str, Field(pattern=r"^[a-z0-9]+$")]
