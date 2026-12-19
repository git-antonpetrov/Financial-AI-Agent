"""Объединяет доступ к подписанным каталогам и вызов внешних инструментов."""

from __future__ import annotations

from .gateway import ExternalGateway
from .runtime import DynamicRuntime

__all__ = [
    "DynamicRuntime",
    "ExternalGateway",
]
