"""Содержит совместимый реэкспорт DSL-контекста смарт-контрактов из общего пакета."""

from src.common.smart_contracts.context import (
    ContractContext,
    _normalize_events as _normalize_events,
    _normalize_utc_datetime as _normalize_utc_datetime,
)

__all__ = [
    "ContractContext",
    "_normalize_events",
    "_normalize_utc_datetime",
]
