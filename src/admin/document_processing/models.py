"""Определяет неизменяемые записи формата и версии компонентов."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

Label = Annotated[str, Field(pattern=r"\S")]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Ratio = Annotated[float, Field(ge=0, le=1)]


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
