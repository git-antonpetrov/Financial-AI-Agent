"""Предоставляет адаптеры провайдеров и протоколы будущих подключений."""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

from .base import (
    AdapterCallContext,
    AdapterResponse,
    BrowserExecutorContract,
    McpProviderContract,
    OfficialApiProviderContract,
    ProviderAdapter,
)

if TYPE_CHECKING:
    from .analytics import (
        AnalyticsBankSourceAdapter,
        AnalyticsDigitalSourceAdapter,
        AnalyticsInvestSourceAdapter,
        AnalyticsSnapshotStoreAdapter,
    )
    from .bank import (
        BankProviderAdapter,
        SimulationBankAdapter,
        translate_bank_error_to_tool_error,
        translate_tool_error_to_bank_error,
    )
    from .digital import (
        DigitalProviderAdapter,
        SimulationDigitalAdapter,
        translate_digital_error_to_tool_error,
        translate_tool_error_to_digital_error,
    )
    from .invest import (
        InvestProviderAdapter,
        PaperInvestTradingAdapter,
        SimulationInvestAdapter,
        translate_invest_error_to_tool_error,
        translate_tool_error_to_invest_error,
    )
    from .wiring import (
        RuntimeToolContext,
        build_runtime_tool_context,
        parse_optional_bool_env,
        resolve_invest_paper_enabled,
        resolve_owner_client_id,
        resolve_rag_search,
    )

_LAZY_EXPORTS: dict[str, str] = {
    "AnalyticsBankSourceAdapter": ".analytics",
    "AnalyticsDigitalSourceAdapter": ".analytics",
    "AnalyticsInvestSourceAdapter": ".analytics",
    "AnalyticsSnapshotStoreAdapter": ".analytics",
    "BankProviderAdapter": ".bank",
    "SimulationBankAdapter": ".bank",
    "translate_bank_error_to_tool_error": ".bank",
    "translate_tool_error_to_bank_error": ".bank",
    "DigitalProviderAdapter": ".digital",
    "SimulationDigitalAdapter": ".digital",
    "translate_digital_error_to_tool_error": ".digital",
    "translate_tool_error_to_digital_error": ".digital",
    "InvestProviderAdapter": ".invest",
    "PaperInvestTradingAdapter": ".invest",
    "SimulationInvestAdapter": ".invest",
    "translate_invest_error_to_tool_error": ".invest",
    "translate_tool_error_to_invest_error": ".invest",
    "RuntimeToolContext": ".wiring",
    "build_runtime_tool_context": ".wiring",
    "parse_optional_bool_env": ".wiring",
    "resolve_invest_paper_enabled": ".wiring",
    "resolve_owner_client_id": ".wiring",
    "resolve_rag_search": ".wiring",
}


def __getattr__(name: str) -> Any:
    """Лениво загружает доменные адаптеры провайдеров при первом обращении."""
    module_name = _LAZY_EXPORTS.get(name)
    if module_name is not None:
        module = import_module(module_name, __name__)
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Возвращает полный список публичных символов пакета адаптеров."""
    return sorted(__all__)

__all__ = [
    "AdapterCallContext",
    "AdapterResponse",
    "AnalyticsBankSourceAdapter",
    "AnalyticsDigitalSourceAdapter",
    "AnalyticsInvestSourceAdapter",
    "AnalyticsSnapshotStoreAdapter",
    "BankProviderAdapter",
    "BrowserExecutorContract",
    "DigitalProviderAdapter",
    "InvestProviderAdapter",
    "McpProviderContract",
    "OfficialApiProviderContract",
    "PaperInvestTradingAdapter",
    "ProviderAdapter",
    "RuntimeToolContext",
    "SimulationBankAdapter",
    "SimulationDigitalAdapter",
    "SimulationInvestAdapter",
    "build_runtime_tool_context",
    "parse_optional_bool_env",
    "resolve_invest_paper_enabled",
    "resolve_owner_client_id",
    "resolve_rag_search",
    "translate_bank_error_to_tool_error",
    "translate_digital_error_to_tool_error",
    "translate_invest_error_to_tool_error",
    "translate_tool_error_to_bank_error",
    "translate_tool_error_to_digital_error",
    "translate_tool_error_to_invest_error",
]
