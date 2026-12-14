"""Описывает инвестиционные намерения, долговечные операции и границы адаптеров."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
import hashlib
import json
from typing import Any, Literal, Protocol, TypedDict, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from ..tools.capabilities import InvestAdapterCapabilities as InvestAdapterCapabilities

InvestStatus = Literal[
    "model_error",
    "invest_read",
    "invest_clarify",
    "invest_error",
    "invest_rejected",
    "awaiting_confirmation",
    "operation_completed",
    "operation_rejected",
    "operation_uncertain",
    "operation_cancelled",
]
InvestAction = Literal[
    "capabilities", "portfolio", "terms", "catalog", "funding_accounts",
    "open_deposit", "open_savings", "open_broker_account", "close_deposit", "close_savings", "close_broker_account",
    "subscribe_catalog_strategy", "unsubscribe_catalog_strategy",
    "design_strategy", "revise_strategy", "pause_strategy", "resume_strategy", "complete_strategy",
    "get_strategy_status",
    "get_quote", "create_order", "cancel_order", "reconcile_order", "list_orders",
]
OperationState = Literal["draft", "sending", "uncertain", "completed", "rejected", "cancelled"]
OrderStatus = Literal["open", "partially_filled", "filled", "cancelled", "rejected"]
OPEN_ACTIONS = frozenset({"open_deposit", "open_savings", "open_broker_account"})
REMOTE_ACTIONS = OPEN_ACTIONS | {
    "close_deposit", "close_savings", "close_broker_account",
    "subscribe_catalog_strategy", "unsubscribe_catalog_strategy",
}


class InvestResult(TypedDict):
    """Возвращает сериализуемый исход узла для Supervisor."""

    status: InvestStatus
    message: str
    invest_data: dict[str, Any] | None
    confirmation: dict[str, Any] | None
    thread_id: str


class StrategyContext(BaseModel):
    """Ограничивает структуру цели, сроков и риска, предложенную моделью."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    goal: str = Field(min_length=1, max_length=300)
    horizon_months: int = Field(ge=1, le=600)
    liquidity: Literal["low", "medium", "high"]
    instruments: list[str] = Field(min_length=1, max_length=10)
    budget: str = Field(min_length=1, max_length=24)
    risk: Literal["low", "medium", "high"]


class InvestIntent(BaseModel):
    """Проверяет недоверенное предложение, без полей владельца, ставки и котировки."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    action: InvestAction
    amount: str | None = Field(default=None, min_length=1, max_length=24)
    bank_account_id: str | None = Field(default=None, max_length=128)
    product_id: str | None = Field(default=None, max_length=128)
    term_months: int | None = Field(default=None, ge=1, le=600)
    broker_account_id: str | None = Field(default=None, max_length=128)
    catalog_strategy_id: str | None = Field(default=None, max_length=128)
    strategy_id: str | None = Field(default=None, max_length=128)
    strategy: StrategyContext | None = None
    instrument: str | None = Field(default=None, max_length=24)
    quantity: int | None = Field(default=None, ge=1, le=1_000_000)
    order_id: str | None = Field(default=None, max_length=128)


@runtime_checkable
class InvestModel(Protocol):
    """Классифицирует запрос внутри инвестиционной ветки."""

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
        """Возвращает одно предложенное намерение в JSON."""


class InvestReadError(Exception):
    """Обозначает непригодный или недоступный ответ чтения."""


class InvestRejectedError(Exception):
    """Обозначает проверенный отказ до исполнения операции."""


class InvestProvenRejectionError(InvestRejectedError):
    """Передаёт прошедшую проверку квитанцию об окончательном отказе провайдера."""

    def __init__(self, evidence: dict[str, Any]) -> None:
        """Сохраняет проверенные поля квитанции для журнала."""
        super().__init__("Провайдер окончательно отклонил закрытие продукта до банковского зачисления.")
        self.evidence = evidence


class InvestConfirmationError(ValueError):
    """Обозначает неверную привязку переданных реквизитов согласия."""


class InvestTermsChangedError(InvestRejectedError):
    """Обозначает доказанное изменение условия до какой-либо записи или движения."""


class InvestUncertainError(Exception):
    """Обозначает отсутствие доказательства результата отправки."""


class InvestClarification(Exception):
    """Хранит уточнение, необходимое для подготовки черновика."""

    def __init__(self, message: str, data: dict[str, Any] | None = None) -> None:
        """Готовит сообщение и допустимые варианты для пользователя."""
        super().__init__(message)
        self.data = data


@dataclass(frozen=True, slots=True)
class InvestOperation:
    """Хранит данные согласия, исходного подключения и допустимый результат."""

    operation_id: str
    thread_id: str
    client_id: str
    action: str
    connection_id: str
    draft_hash: str
    prepared_at: datetime
    expires_at: datetime
    details: dict[str, Any]
    status: OperationState = "draft"
    nonce: str | None = None
    sent_at: datetime | None = None
    result: dict[str, Any] | None = None
    provider_id: str | None = None


@dataclass(frozen=True, slots=True)
class Quote:
    """Хранит учебную рублёвую цену, лот и срок действия котировки."""

    instrument: str
    price: Decimal
    lot_size: int
    quoted_at: datetime
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class PaperOrderResult:
    """Описывает подтверждённое состояние поручения учебного адаптера."""

    order_id: str
    status: OrderStatus
    filled_quantity: int
    executed_amount: Decimal


class TradingAdapter(Protocol):
    """Определяет контракт учебных котировок и подтверждённых состояний поручений."""

    connection_id: str
    supported_instruments: tuple[str, ...]

    def quote(self, instrument: str, *, now: datetime) -> Quote:
        """Возвращает цену, лот и срок действия учебной котировки."""

    def place_order(self, operation: InvestOperation) -> PaperOrderResult:
        """Размещает подтверждённую заявку с устойчивым идентификатором и действующим резервом."""

    def reconcile(self, order_id: str, *, client_id: str) -> PaperOrderResult | None:
        """Возвращает подтверждённое состояние указанного поручения владельца."""

    def cancel(self, operation: InvestOperation) -> PaperOrderResult:
        """Отменяет остаток заявки согласно подтверждённому владельцем снимку."""


class InvestService(Protocol):
    """Разделяет подграф и учебный инвестиционный HTTP-сервис."""

    connection_id: str

    def get_portfolio(self, client_id: str) -> dict[str, list[dict[str, Any]]]:
        """Возвращает нормализованные продукты указанного владельца."""

    def get_product_terms(self) -> dict[str, Any]:
        """Возвращает текущие ставки и сроки учебных продуктов."""

    def get_funding_accounts(self, client_id: str) -> list[dict[str, Any]]:
        """Возвращает нормализованные банковские счета указанного владельца."""

    def get_strategies(self) -> list[dict[str, Any]]:
        """Возвращает учебный каталог без пользовательских версий."""

    def execute(self, operation: InvestOperation) -> dict[str, Any]:
        """Отправляет одну подтверждённую мутацию со стабильным ключом и nonce."""

    def reconcile(self, operation: InvestOperation) -> dict[str, Any] | None:
        """Читает подтверждающую квитанцию строго по реквизитам отправки."""


def canonical_json(value: object) -> str:
    """Кодирует JSON для сравнения черновиков и сохранения снимков."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def draft_digest(operation: InvestOperation) -> str:
    """Связывает согласие с деталями, владельцем, потоком и исходным подключением."""
    fields = {
        "operation_id": operation.operation_id,
        "thread_id": operation.thread_id,
        "client_id": operation.client_id,
        "action": operation.action,
        "connection_id": operation.connection_id,
        "expires_at": operation.expires_at.isoformat(),
        "details": operation.details,
    }
    if operation.provider_id is not None:
        fields["provider_id"] = operation.provider_id
    return hashlib.sha256(canonical_json(fields).encode("utf-8")).hexdigest()
