"""Определяет базовые типы, идентификаторы и описание источника обработки."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

Label = Annotated[str, Field(pattern=r"\S")]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Ratio = Annotated[float, Field(ge=0, le=1)]
Method = Literal["native", "ocr", "mixed", "none"]


class Record(BaseModel):
    """Запрещает неизвестные поля, подмену типов и нечисловые значения измерений."""

    model_config = ConfigDict(
        frozen=True, strict=True, extra="forbid", allow_inf_nan=False, revalidate_instances="always"
    )


class Component(Record):
    """Идентифицирует использованную версию алгоритма или весов модели."""

    name: Label
    version: Label
    sha256: Digest | None = None


class ExecutionProfile(Record):
    """Отмечает место обработки и вычислительное устройство."""

    location: Literal["local", "server"]
    device: Literal["cpu", "gpu"] = "cpu"


class Source(Record):
    """Связывает результат с байтами оригинала независимо от расширения имени."""

    original_sha256: Digest
    filename: Annotated[Label, Field(pattern=r"^[^/\\:\x00\r\n]*[^/\\:\x00\r\n. ]$")]
    actual_format: Annotated[str, Field(pattern=r"^[a-z0-9]+$")]
