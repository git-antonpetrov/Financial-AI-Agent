"""Предоставляет внутрипроцессную точку входа рантайма финансового агента."""

from __future__ import annotations

from importlib import import_module
from typing import Any

_EXPORTS: dict[str, tuple[str, str]] = {
    "AnalyticsAccessDenied": (".shared.models", "AnalyticsAccessDenied"),
    "AnalyticsDataMode": (".agents.analytics.models", "AnalyticsDataMode"),
    "AnalyticsDomain": (".agents.analytics.models", "AnalyticsDomain"),
    "AnalyticsModel": (".agents.analytics.models", "AnalyticsModel"),
    "AnalyticsPeriodPreset": (".agents.analytics.models", "AnalyticsPeriodPreset"),
    "AnalyticsResult": (".agents.analytics.models", "AnalyticsResult"),
    "AnalyticsRuntime": (".agents.analytics.graph", "AnalyticsRuntime"),
    "AnalyticsScenario": (".agents.analytics.models", "AnalyticsScenario"),
    "AnalyticsStatus": (".agents.analytics.models", "AnalyticsStatus"),
    "AnalyticsStore": (".agents.analytics.store", "AnalyticsStore"),
    "ContractAuthor": (".agents.digital_ruble", "ContractAuthor"),
    "CoverageStatus": (".agents.analytics.models", "CoverageStatus"),
    "DeclarativeContractSpec": (".agents.digital_ruble", "DeclarativeContractSpec"),
    "DigitalAuthorError": (".agents.digital_ruble", "DigitalAuthorError"),
    "DigitalCatalogError": (".agents.digital_ruble", "DigitalCatalogError"),
    "DigitalValidationError": (".agents.digital_ruble", "DigitalValidationError"),
    "DynamicRuntime": (".tools", "DynamicRuntime"),
    "ExternalGateway": (".tools", "ExternalGateway"),
    "InMemoryThreadOwnerStore": (".storage", "InMemoryThreadOwnerStore"),
    "ModelCallError": (".shared", "ModelCallError"),
    "PostgresCheckpointSaver": (".shared", "PostgresCheckpointSaver"),
    "PostgresThreadOwnerStore": (".storage", "PostgresThreadOwnerStore"),
    "RagHit": (".agents.knowledge.rag", "RagHit"),
    "RagSearchError": (".agents.knowledge.rag", "RagSearchError"),
    "StructuredDealConditions": (".agents.digital_ruble", "StructuredDealConditions"),
    "Supervisor": (".agents.supervisor.graph", "Supervisor"),
    "SupervisorResult": (".agents.supervisor.graph", "SupervisorResult"),
    "TemplateCatalog": (".agents.digital_ruble", "TemplateCatalog"),
    "ThreadOwnerStore": (".storage", "ThreadOwnerStore"),
}

__all__ = [
    "AnalyticsAccessDenied",
    "AnalyticsDataMode",
    "AnalyticsDomain",
    "AnalyticsModel",
    "AnalyticsPeriodPreset",
    "AnalyticsResult",
    "AnalyticsRuntime",
    "AnalyticsScenario",
    "AnalyticsStatus",
    "AnalyticsStore",
    "ContractAuthor",
    "CoverageStatus",
    "DeclarativeContractSpec",
    "DigitalAuthorError",
    "DigitalCatalogError",
    "DigitalValidationError",
    "DynamicRuntime",
    "ExternalGateway",
    "InMemoryThreadOwnerStore",
    "ModelCallError",
    "PostgresCheckpointSaver",
    "PostgresThreadOwnerStore",
    "RagHit",
    "RagSearchError",
    "StructuredDealConditions",
    "Supervisor",
    "SupervisorResult",
    "TemplateCatalog",
    "ThreadOwnerStore",
]


def __getattr__(name: str) -> Any:
    """Лениво импортирует публичные символы рантайма только при первом обращении."""
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(import_module(module_name, __name__), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    """Возвращает список доступных публичных атрибутов модуля."""
    return sorted(set(globals()) | set(__all__))
