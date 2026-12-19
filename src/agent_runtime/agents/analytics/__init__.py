"""Предоставляет аналитический подграф: чтение сохранённых снимков и детерминированный расчёт показателей."""

from __future__ import annotations

from importlib import import_module
from typing import Any

_EXPORTS: dict[str, tuple[str, str]] = {
    "ALL_ANALYTICS_DOMAINS": (".models", "ALL_ANALYTICS_DOMAINS"),
    "ANALYTICS_INTENT_INSTRUCTION": (".instructions", "ANALYTICS_INTENT_INSTRUCTION"),
    "ANALYTICS_INTENT_JSON_SCHEMA": (".models", "ANALYTICS_INTENT_JSON_SCHEMA"),
    "AnalyticsDataMode": (".models", "AnalyticsDataMode"),
    "AnalyticsDomain": (".models", "AnalyticsDomain"),
    "AnalyticsIntent": (".models", "AnalyticsIntent"),
    "AnalyticsModel": (".models", "AnalyticsModel"),
    "AnalyticsPeriodPreset": (".models", "AnalyticsPeriodPreset"),
    "AnalyticsResult": (".models", "AnalyticsResult"),
    "AnalyticsRuntime": (".graph", "AnalyticsRuntime"),
    "AnalyticsScenario": (".models", "AnalyticsScenario"),
    "AnalyticsStatus": (".models", "AnalyticsStatus"),
    "AnalyticsStore": (".store", "AnalyticsStore"),
    "CoverageStatus": (".models", "CoverageStatus"),
    "DomainDataset": (".engine", "DomainDataset"),
    "PeriodClarificationError": (".engine", "PeriodClarificationError"),
    "ResolvedPeriod": (".engine", "ResolvedPeriod"),
    "canonical_json": (".models", "canonical_json"),
    "compute_market_revaluation": (".engine", "compute_market_revaluation"),
    "compute_period_report": (".engine", "compute_period_report"),
    "compute_summary": (".engine", "compute_summary"),
    "resolve_period_bounds": (".engine", "resolve_period_bounds"),
    "sanitize_analytics_text": (".models", "sanitize_analytics_text"),
}

__all__ = sorted(_EXPORTS)


def __getattr__(name: str) -> Any:
    """Лениво импортирует публичный символ аналитического пакета при первом обращении."""
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(import_module(module_name, __name__), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    """Возвращает полный список публичных символов пакета аналитики."""
    return sorted(set(globals()) | set(__all__))
