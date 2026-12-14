"""Предоставляет банковский подграф, доменные модели, инструменты, HTTP-клиент и журнал операций."""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

from .http import HttpBankClient
from .instructions import BANK_AGENT_INSTRUCTION
from .models import (
    BANK_INTENT_JSON_SCHEMA,
    BANK_TOOL_REGISTRY,
    BankAccount,
    BankAction,
    BankAdapterCapabilities,
    BankAutoPayment,
    BankCard,
    BankCardActionResult,
    BankCategoryFilter,
    BankCloseAccountResult,
    BankEnvironment,
    BankIntent,
    BankModel,
    BankOperationRecord,
    BankOperationStatus,
    BankService,
    BankServiceAmbiguousError,
    BankServiceError,
    BankServiceReadError,
    BankServiceRejectionError,
    BankStatus,
    BankTariff,
    BankToolMode,
    BankToolSpec,
    BankTransaction,
    BankTransferResult,
    BankTransferType,
    format_money,
    mask_account_number,
    mask_card_number,
    mask_card_references,
    sanitize_card_text,
    sanitize_signed_receipt,
    validate_money,
)
from .store import BankOperationStore, InMemoryBankOperationStore, SqliteBankOperationStore
from .tools import (
    AdmissionResult,
    PreparedBankAction,
    admit_bank_operation,
    compute_draft_hash,
    compute_statement_summary,
    draft_hash_matches,
    prepare_bank_action,
    serialize_account,
    serialize_card,
    validate_autopayment_capabilities,
    verify_account_ownership,
    verify_card_ownership,
)

if TYPE_CHECKING:
    from .graph import BankGraph, BankRuntimeContext, outcome_from_record, record_to_bank_data

_LAZY_GRAPH_EXPORTS = frozenset({"BankGraph", "BankRuntimeContext", "outcome_from_record", "record_to_bank_data"})


def __getattr__(name: str) -> Any:
    """Лениво загружает классы и функции подграфа ``bank.graph`` при первом обращении."""
    if name in _LAZY_GRAPH_EXPORTS:
        module = import_module(".graph", __name__)
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    """Возвращает полный список публичных символов банковского пакета."""
    return sorted(__all__)


__all__ = [
    "AdmissionResult",
    "BANK_AGENT_INSTRUCTION",
    "BANK_INTENT_JSON_SCHEMA",
    "BANK_TOOL_REGISTRY",
    "BankAccount",
    "BankAction",
    "BankAdapterCapabilities",
    "BankAutoPayment",
    "BankCard",
    "BankCardActionResult",
    "BankCategoryFilter",
    "BankCloseAccountResult",
    "BankEnvironment",
    "BankGraph",
    "BankIntent",
    "BankModel",
    "BankOperationRecord",
    "BankOperationStatus",
    "BankOperationStore",
    "BankRuntimeContext",
    "BankService",
    "BankServiceAmbiguousError",
    "BankServiceError",
    "BankServiceReadError",
    "BankServiceRejectionError",
    "BankStatus",
    "BankTariff",
    "BankToolMode",
    "BankToolSpec",
    "BankTransaction",
    "BankTransferResult",
    "BankTransferType",
    "HttpBankClient",
    "InMemoryBankOperationStore",
    "PreparedBankAction",
    "SqliteBankOperationStore",
    "admit_bank_operation",
    "compute_draft_hash",
    "compute_statement_summary",
    "draft_hash_matches",
    "format_money",
    "mask_account_number",
    "mask_card_number",
    "mask_card_references",
    "outcome_from_record",
    "prepare_bank_action",
    "record_to_bank_data",
    "sanitize_card_text",
    "sanitize_signed_receipt",
    "serialize_account",
    "serialize_card",
    "validate_autopayment_capabilities",
    "validate_money",
    "verify_account_ownership",
    "verify_card_ownership",
]
