"""Предоставляет контур DSL смарт-контрактов цифрового рубля: каталог, автор, компилятор и песочница."""

from __future__ import annotations

from importlib import import_module
from typing import Any

_EXPORTS: dict[str, tuple[str, str]] = {
    "ALLOWED_CONTRACT_CAPABILITIES": (".models", "ALLOWED_CONTRACT_CAPABILITIES"),
    "ALLOWED_ON_EXECUTE": (".models", "ALLOWED_ON_EXECUTE"),
    "ALLOWED_ON_EXPIRE": (".models", "ALLOWED_ON_EXPIRE"),
    "ALLOWED_TRUSTED_ORACLES": (".models", "ALLOWED_TRUSTED_ORACLES"),
    "AuthorModel": (".author", "AuthorModel"),
    "CatalogDocument": (".catalog", "CatalogDocument"),
    "CatalogSearchOutcome": (".models", "CatalogSearchOutcome"),
    "CatalogSearchResult": (".catalog", "CatalogSearchResult"),
    "CatalogTemplate": (".catalog", "CatalogTemplate"),
    "CompiledContractArtifact": (".compiler", "CompiledContractArtifact"),
    "ContractAuthor": (".author", "ContractAuthor"),
    "ContractContext": (".smart_contracts", "ContractContext"),
    "ContractSimulationReport": (".compiler", "ContractSimulationReport"),
    "DIGITAL_AUTHOR_INSTRUCTION": (".author", "DIGITAL_AUTHOR_INSTRUCTION"),
    "DeclarativeContractSpec": (".models", "DeclarativeContractSpec"),
    "DigitalAdapterCapabilities": (".models", "DigitalAdapterCapabilities"),
    "DigitalAuthorError": (".models", "DigitalAuthorError"),
    "DigitalCatalogError": (".models", "DigitalCatalogError"),
    "DigitalEnvironment": (".models", "DigitalEnvironment"),
    "DigitalValidationError": (".models", "DigitalValidationError"),
    "SandboxExecutionError": (".smart_contracts", "SandboxExecutionError"),
    "SimulationScenarioResult": (".compiler", "SimulationScenarioResult"),
    "SmartContractSandbox": (".smart_contracts", "SmartContractSandbox"),
    "StructuredDealConditions": (".models", "StructuredDealConditions"),
    "TemplateCatalog": (".catalog", "TemplateCatalog"),
    "canonical_contract_spec_and_hash": (".compiler", "canonical_contract_spec_and_hash"),
    "canonical_json": (".models", "canonical_json"),
    "compile_and_simulate": (".compiler", "compile_and_simulate"),
    "compile_contract_dsl": (".compiler", "compile_contract_dsl"),
    "parse_contract_datetime": (".dates", "parse_contract_datetime"),
    "simulate_contract": (".compiler", "simulate_contract"),
    "validate_contract_spec": (".compiler", "validate_contract_spec"),
    "validate_contract_token": (".models", "validate_contract_token"),
}

__all__ = sorted(_EXPORTS)


def __getattr__(name: str) -> Any:
    """Лениво импортирует публичный символ пакета цифрового рубля при первом обращении."""
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(import_module(module_name, __name__), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    """Возвращает полный список публичных символов пакета цифрового рубля."""
    return sorted(set(globals()) | set(__all__))
