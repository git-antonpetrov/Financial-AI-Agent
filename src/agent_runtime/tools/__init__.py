"""Предоставляет динамический слой обнаружения и исполнения внешних инструментов рантайма."""

from __future__ import annotations

from .connectors import DynamicRuntime, ExternalGateway

__all__ = [
    "DynamicRuntime",
    "ExternalGateway",
]
