"""Предоставляет подграф цифрового рубля, каталог шаблонов, автора, компилятор и HTTP-адаптер."""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

from .author import AuthorModel, ContractAuthor
from .catalog import CatalogDocument, CatalogSearchResult, CatalogTemplate, TemplateCatalog
from .compiler import (
    CompiledContractArtifact,
    ContractSimulationReport,
    SimulationScenarioResult,
    canonical_contract_spec_and_hash,
    compile_and_simulate,
    compile_contract_dsl,
    simulate_contract,
    validate_contract_spec,
)
from .models import (
    ALLOWED_CONTRACT_CAPABILITIES,
    ALLOWED_ON_EXECUTE,
    ALLOWED_ON_EXPIRE,
    ALLOWED_TRUSTED_ORACLES,
    CatalogSearchOutcome,
    DeclarativeContractSpec,
    DigitalAction,
    DigitalAdapterCapabilities,
    DigitalAuthorError,
    DigitalCatalogError,
    DigitalClarification,
    DigitalConfirmationError,
    DigitalContractState,
    DigitalIntent,
    DigitalModel,
    DigitalOperation,
    DigitalOperationState,
    DigitalProvenRejectionError,
    DigitalReadError,
    DigitalRejectedError,
    DigitalResult,
    DigitalService,
    DigitalStatus,
    DigitalUncertainError,
    DigitalValidationError,
    StructuredDealConditions,
    mask_wallet_number,
    mask_wallet_references,
    normalize_wallet_identifier,
    sanitize_wallet_text,
)
from .store import DigitalStore

if TYPE_CHECKING:
    from .graph import DigitalRuntime
    from .http import HttpDigitalClient

_LAZY_EXPORTS: dict[str, str] = {
    "DigitalRuntime": ".graph",
    "HttpDigitalClient": ".http",
}


def __getattr__(name: str) -> Any:
    """Лениво загружает рантайм графа и HTTP-клиент цифрового рубля при первом обращении."""
    module_name = _LAZY_EXPORTS.get(name)
    if module_name is not None:
        module = import_module(module_name, __name__)
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Возвращает полный список публичных символов пакета цифрового рубля."""
    return sorted(__all__)

__all__ = [
    "ALLOWED_CONTRACT_CAPABILITIES",
    "ALLOWED_ON_EXECUTE",
    "ALLOWED_ON_EXPIRE",
    "ALLOWED_TRUSTED_ORACLES",
    "AuthorModel",
    "CatalogDocument",
    "CatalogSearchOutcome",
    "CatalogSearchResult",
    "CatalogTemplate",
    "CompiledContractArtifact",
    "ContractAuthor",
    "ContractSimulationReport",
    "DeclarativeContractSpec",
    "DigitalAction",
    "DigitalAdapterCapabilities",
    "DigitalAuthorError",
    "DigitalCatalogError",
    "DigitalClarification",
    "DigitalConfirmationError",
    "DigitalContractState",
    "DigitalIntent",
    "DigitalModel",
    "DigitalOperation",
    "DigitalOperationState",
    "DigitalProvenRejectionError",
    "DigitalReadError",
    "DigitalRejectedError",
    "DigitalResult",
    "DigitalRuntime",
    "DigitalService",
    "DigitalStatus",
    "DigitalStore",
    "DigitalUncertainError",
    "DigitalValidationError",
    "HttpDigitalClient",
    "SimulationScenarioResult",
    "StructuredDealConditions",
    "TemplateCatalog",
    "canonical_contract_spec_and_hash",
    "compile_and_simulate",
    "compile_contract_dsl",
    "mask_wallet_number",
    "mask_wallet_references",
    "normalize_wallet_identifier",
    "sanitize_wallet_text",
    "simulate_contract",
    "validate_contract_spec",
]
