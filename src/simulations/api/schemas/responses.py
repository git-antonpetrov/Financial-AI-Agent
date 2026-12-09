"""Определяет схемы ответов API симуляций."""

import datetime as dt
import json
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import inspect as sa_inspect


class BaseResponseModel(BaseModel):
    """
    Базовая схема ответа API с поддержкой сериализации из атрибутов ORM (from_attributes=True)
    и обратной совместимостью со словароподобным доступом (__getitem__, __contains__).
    """

    model_config = ConfigDict(from_attributes=True)

    def __getitem__(self, item: str):
        return getattr(self, item)

    def __contains__(self, item: str) -> bool:
        return hasattr(self, item)


# ============================================================================
# СХЕМЫ БАНКОВСКИХ ОТВЕТОВ
# ============================================================================


class TariffResponse(BaseResponseModel):
    id: str | None = None
    name: str | None = None
    service_cost: Decimal | None = Field(default=Decimal("0.00"))
    non_sbp_limit: Decimal | None = Field(default=Decimal("0.00"))
    sbp_limit: Decimal | None = Field(default=Decimal("30000000.00"))
    cash_withdrawal_limit: Decimal | None = Field(default=Decimal("0.00"))
    cash_withdrawal_fee: Decimal | None = Field(default=Decimal("100.00"))
    transfer_over_limit_fee_percent: Decimal | None = Field(default=Decimal("2.00"))
    deposit_fee: Decimal | None = Field(default=Decimal("0.00"))


class AccountResponse(BaseResponseModel):
    id: str | None = None
    client_id: str | None = None
    account_number: str | None = None
    balance: Decimal | None = Field(default=Decimal("0.00"))
    currency: str | None = "RUB"
    tariff_id: str | None = None
    status: str | None = "active"
    created_at: dt.datetime | None = None


class CardResponse(BaseResponseModel):
    """Описывает банковскую карту и необязательную подписанную квитанцию мутации."""

    id: str | None = None
    account_id: str | None = None
    card_number: str | None = None
    status: str | None = "active"
    created_at: dt.datetime | None = None
    signed_receipt: dict[str, Any] | None = None


class TransactionResponse(BaseResponseModel):
    id: str | None = None
    account_id: str | None = None
    category: str | None = None
    operation_type: str | None = None
    amount: Decimal | None = Field(default=Decimal("0.00"))
    commission: Decimal | None = Field(default=Decimal("0.00"))
    description: str | None = None
    status: str | None = "completed"
    date: dt.date | None = None
    time: dt.time | None = None


class BankAnalyticsTransactionResponse(TransactionResponse):
    """Возвращает клиентскую выписку со связью проводок по собственным счетам."""

    client_id: str
    idempotency_key: str | None = None
    counterparty_account_id: str | None = None
    counterparty_scope: Literal["own", "external", "unknown"] = "unknown"


class AutoPaymentResponse(BaseResponseModel):
    """Возвращает исходную и текущую даты автоплатежа и необязательную подписанную квитанцию."""

    id: str | None = None
    account_id: str | None = None
    amount: Decimal | None = Field(default=Decimal("0.00"))
    recipient: str | None = None
    schedule: str | None = None
    first_payment_date: dt.date | None = None
    next_payment_date: dt.date | None = None
    is_active: bool | None = True
    signed_receipt: dict[str, Any] | None = None


# ============================================================================
# СХЕМЫ КРИПТОГРАФИЧЕСКИХ ЧЕКОВ И СЕРТИФИКАТОВ (БЛОК 5 АРХИТЕКТУРЫ)
# ============================================================================


class SignedReceiptData(BaseResponseModel):
    """Описывает каноническое тело подписанной банковской квитанции."""

    receipt_id: str
    action: str
    status: str = "completed"
    timestamp: str
    request_nonce: str | None = None
    data: dict = Field(default_factory=dict)


class SignedReceiptResponse(BaseResponseModel):
    """Возвращает подпись квитанции и сертификаты для её проверки."""

    receipt: SignedReceiptData
    signature: str
    algorithm: str = "SHA256withRSA-PSS"
    signer_cn: str = "Financial AI Simulation Bank"
    cert_fingerprint: str
    bank_cert_serial: str | None = None
    bank_cert_pem: str
    ca_cert_pem: str | None = None


# ============================================================================
# СХЕМЫ ИНВЕСТИЦИОННЫХ ОТВЕТОВ
# ============================================================================


class InvestmentStrategyResponse(BaseResponseModel):
    id: str | None = None
    name: str | None = None
    expected_yield: Decimal | None = Field(default=Decimal("0.00"))
    risk_level: str | None = None
    instruments: str | None = None
    commission_fee: Decimal | None = Field(default=Decimal("0.00"))


class SavingsAccountResponse(BaseResponseModel):
    """Возвращает накопительный счёт и квитанцию при его открытии."""

    id: str | None = None
    client_id: str | None = None
    account_number: str | None = None
    balance: Decimal | None = Field(default=Decimal("0.00"))
    interest_rate: Decimal | None = Field(default=Decimal("0.00"))
    status: str | None = "active"
    next_payment_date: dt.datetime | None = None
    next_payment_amount: Decimal | None = Field(default=Decimal("0.00"))
    opened_at: dt.datetime | None = None
    signed_receipt: SignedReceiptResponse | dict[str, Any] | None = None


class DepositResponse(BaseResponseModel):
    """Возвращает вклад и квитанцию при его открытии."""

    id: str | None = None
    client_id: str | None = None
    account_number: str | None = None
    balance: Decimal | None = Field(default=Decimal("0.00"))
    interest_rate: Decimal | None = Field(default=Decimal("0.00"))
    term_months: int | None = 12
    status: str | None = "active"
    next_payment_date: dt.datetime | None = None
    next_payment_amount: Decimal | None = Field(default=Decimal("0.00"))
    opened_at: dt.datetime | None = None
    signed_receipt: SignedReceiptResponse | dict[str, Any] | None = None


class BrokerAccountResponse(BaseResponseModel):
    """Возвращает брокерский счёт и квитанцию при его открытии."""

    id: str | None = None
    client_id: str | None = None
    account_number: str | None = None
    balance: Decimal | None = Field(default=Decimal("0.00"))
    monthly_income: Decimal | None = Field(default=Decimal("0.00"))
    strategy_id: str | None = None
    status: str | None = "active"
    next_commission_date: dt.datetime | None = None
    opened_at: dt.datetime | None = None
    signed_receipt: SignedReceiptResponse | dict[str, Any] | None = None


class PortfolioResponse(BaseResponseModel):
    savings_accounts: list[SavingsAccountResponse] = Field(default_factory=list)
    deposits: list[DepositResponse] = Field(default_factory=list)
    broker_accounts: list[BrokerAccountResponse] = Field(default_factory=list)


# ============================================================================
# СХЕМЫ ОТВЕТОВ ЦИФРОВОГО РУБЛЯ
# ============================================================================


def _parse_contract_spec(raw_spec: Any) -> dict[str, Any] | None:
    """Преобразует JSON-строку спецификации контракта в словарь или возвращает None."""
    if raw_spec is None:
        return None
    if isinstance(raw_spec, dict):
        return raw_spec
    if isinstance(raw_spec, str):
        text = raw_spec.strip()
        if not text:
            return None
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("contract_spec должен быть JSON-объектом")
        return parsed
    raise ValueError("Некорректный тип contract_spec")


class _InvestmentOpenLink(BaseResponseModel):
    """Хранит минимальные реквизиты связи инвестиции с открывающей проводкой."""

    idempotency_key: str | None = None
    source_bank_account_id: str | None = None
    initial_amount: Decimal | None = None


class _InvestmentCloseLink(_InvestmentOpenLink):
    """Хранит минимальные реквизиты связи инвестиции с возвратом средств."""

    close_idempotency_key: str | None = None
    payout_key: str | None = None
    payout_account_id: str | None = None
    returned_amount: Decimal | None = None
    closed_at: dt.datetime | None = None


class AnalyticsSavingsAccountResponse(SavingsAccountResponse, _InvestmentCloseLink):
    """Возвращает накопительный счёт со связями межкнижных проводок."""


class AnalyticsDepositResponse(DepositResponse, _InvestmentCloseLink):
    """Возвращает вклад со связями межкнижных проводок."""


class AnalyticsBrokerAccountResponse(BrokerAccountResponse, _InvestmentOpenLink):
    """Возвращает брокерский счёт со связью открывающей проводки."""


class AnalyticsPortfolioResponse(BaseResponseModel):
    """Возвращает портфель владельца для аналитического чтения."""

    savings_accounts: list[AnalyticsSavingsAccountResponse]
    deposits: list[AnalyticsDepositResponse]
    broker_accounts: list[AnalyticsBrokerAccountResponse]


class WalletResponse(BaseResponseModel):
    """Возвращает полные сведения о кошельке цифрового рубля."""

    id: str | None = None
    client_id: str | None = None
    wallet_number: str | None = None
    balance: Decimal | None = Field(default=Decimal("0.00"))
    frozen_balance: Decimal | None = Field(default=Decimal("0.00"))
    status: str | None = "active"
    opened_at: dt.datetime | None = None


class WalletLookupResponse(BaseResponseModel):
    """Возвращает публичные реквизиты получателя без раскрытия остатка."""

    id: str | None = None
    client_id: str | None = None
    wallet_number: str | None = None
    status: str | None = "active"


class RubleTransactionResponse(BaseResponseModel):
    """Возвращает операцию цифрового рубля и опциональную подписанную квитанцию."""

    id: str | None = None
    sender_wallet_id: str | None = None
    receiver_wallet_id: str | None = None
    amount: Decimal | None = Field(default=Decimal("0.00"))
    status: str | None = "completed"
    smart_contract_id: str | None = None
    signature: str | None = None
    timestamp: dt.datetime | None = None
    signed_receipt: SignedReceiptResponse | dict[str, Any] | None = None


class RubleAnalyticsTransactionResponse(RubleTransactionResponse):
    """Возвращает движение только для подтверждённого владельца кошелька."""

    client_id: str
    operation_type: str
    idempotency_key: str | None = None
    bank_account_id: str | None = None


class SmartContractEventResponse(BaseResponseModel):
    """Возвращает подтверждённое внешнее событие смарт-контракта."""

    id: str | None = None
    contract_id: str | None = None
    event_type: str | None = None
    status: str | None = None
    oracle_name: str | None = None
    reason: str | None = None
    occurred_at: dt.datetime | None = None


class SmartContractResponse(BaseResponseModel):
    """Возвращает смарт-контракт с безопасным чтением событий и разбором спецификации."""

    id: str | None = None
    creator_wallet_id: str | None = None
    receiver_wallet_id: str | None = None
    amount: Decimal | None = Field(default=Decimal("0.00"))
    condition_type: str | None = None
    contract_code: str | None = None
    contract_spec: dict[str, Any] | None = None
    contract_hash: str | None = None
    template_id: str | None = None
    template_version: str | None = None
    timezone: str | None = None
    scheduled_at: dt.datetime | None = None
    expires_at: dt.datetime | None = None
    cancelled_at: dt.datetime | None = None
    allow_cancel: bool = True
    condition_status: str | None = "pending"
    status: str | None = "active"
    error_message: str | None = None
    created_at: dt.datetime | None = None
    executed_at: dt.datetime | None = None
    events: list[SmartContractEventResponse] = Field(default_factory=list)
    signed_receipt: SignedReceiptResponse | dict[str, Any] | None = None

    @model_validator(mode="before")
    @classmethod
    def _prepare_orm_or_dict(cls, value: Any) -> Any:
        """Избегает ленивой догрузки unloaded-связей async SQLAlchemy и разбирает contract_spec."""
        if isinstance(value, cls):
            return value
        if isinstance(value, dict):
            data = dict(value)
            data["contract_spec"] = _parse_contract_spec(data.get("contract_spec"))
            if data.get("allow_cancel") is None:
                data["allow_cancel"] = True
            if data.get("events") is None:
                data["events"] = []
            return data

        insp = sa_inspect(value, raiseerr=False)
        unloaded = getattr(insp, "unloaded", set()) if insp is not None else set()
        is_transient = bool(getattr(insp, "transient", False)) if insp is not None else True

        scalar_fields = (
            "id",
            "creator_wallet_id",
            "receiver_wallet_id",
            "amount",
            "condition_type",
            "contract_code",
            "contract_spec",
            "contract_hash",
            "template_id",
            "template_version",
            "timezone",
            "scheduled_at",
            "expires_at",
            "cancelled_at",
            "allow_cancel",
            "condition_status",
            "status",
            "error_message",
            "created_at",
            "executed_at",
        )
        extracted: dict[str, Any] = {}
        for field in scalar_fields:
            if insp is None or is_transient or field not in unloaded:
                extracted[field] = getattr(value, field, None)
            else:
                extracted[field] = None

        extracted["contract_spec"] = _parse_contract_spec(extracted.get("contract_spec"))
        if extracted.get("allow_cancel") is None:
            extracted["allow_cancel"] = True

        if insp is None:
            raw_events = getattr(value, "events", None)
            extracted["events"] = list(raw_events) if isinstance(raw_events, (list, tuple)) else []
        elif "events" not in unloaded:
            raw_events = getattr(value, "events", None)
            extracted["events"] = list(raw_events) if isinstance(raw_events, (list, tuple)) else []
        else:
            extracted["events"] = []

        raw_receipt = getattr(value, "signed_receipt", None)
        extracted["signed_receipt"] = raw_receipt if isinstance(raw_receipt, (dict, SignedReceiptResponse)) else None
        return extracted


# ============================================================================
# СХЕМЫ СЕРТИФИКАТОВ И УСПЕШНЫХ ОПЕРАЦИЙ (БЛОК 5 АРХИТЕКТУРЫ)
# ============================================================================


class TransferSuccessResponse(BaseResponseModel):
    status: str = "success"
    transaction_id: str | None = None
    signed_receipt: SignedReceiptResponse | None = None


class BankCertificatesInfoResponse(BaseResponseModel):
    root_ca_pem: str
    bank_cert_pem: str
    bank_fingerprint: str
    signer_cn: str
