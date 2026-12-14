"""Читает изменяемый каталог сетевых связей рабочего проекта."""

import os
import stat
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError, model_validator

LIVE_CATALOG = Path("/monitoring/network-links.json")
SEED_CATALOG = Path("/app/share/docker-links.json")
_MAX_BYTES = 48 * 1024
_Name = Annotated[str, Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,95}$")]
_Text = Annotated[str, Field(min_length=1, max_length=180, pattern=r"^[^\x00-\x1F\x7F]+$")]


class NetworkReference(BaseModel):
    """Различает TCP, Unix-сокет и документированную внешнюю границу."""

    model_config = ConfigDict(extra="forbid", strict=True, serialize_by_alias=True)

    origin: _Name = Field(alias="from")
    to: _Name
    network: _Name | None
    port: int | None = Field(ge=1, le=65535)
    protocol: _Text
    ru: _Text
    en: _Text
    boundary: Literal["ingress", "egress"] | None = None
    label_ru: _Text | None = None
    label_en: _Text | None = None

    @model_validator(mode="after")
    def validate_route(self) -> Self:
        """Проверяет согласованность порта, сети и типа границы."""
        if (self.network is None) != (self.port is None):
            raise ValueError("TCP requires both port and network")
        if self.boundary is not None and self.port is None:
            raise ValueError("External boundary requires TCP port")
        if self.boundary is None and (self.label_ru is not None or self.label_en is not None):
            raise ValueError("External labels require a boundary")
        return self


_Catalog = TypeAdapter(Annotated[list[NetworkReference], Field(max_length=160)])


def _read(path: Path) -> list[NetworkReference]:
    """Ограничивает размер чтения и не следует по ссылке или специальному файлу."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if path.is_symlink():
        raise OSError("Expected a regular file")
    with os.fdopen(os.open(path, flags), "rb") as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
            raise OSError("Expected a regular file")
        data = stream.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES:
        raise ValueError("Catalog exceeds its size limit")
    catalog = _Catalog.validate_json(data)
    keys = {(edge.origin, edge.to, edge.network, edge.port, edge.boundary) for edge in catalog}
    if len(keys) != len(catalog):
        raise ValueError("Duplicate catalog link")
    return catalog


def read_network_catalog() -> list[NetworkReference] | None:
    """Берёт исправный файл оператора или исходный каталог при его отсутствии."""
    try:
        try:
            return _read(LIVE_CATALOG)
        except FileNotFoundError:
            return _read(SEED_CATALOG)
    except (OSError, ValueError, ValidationError):
        return None
