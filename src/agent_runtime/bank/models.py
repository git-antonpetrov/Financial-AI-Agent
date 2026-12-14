"""Определяет доменные модели, протоколы, схемы намерений и реестр банковских инструментов."""

from __future__ import annotations

import copy
from dataclasses import dataclass
import datetime as dt
from decimal import Decimal
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..shared.models import ModelCallError as ModelCallError
from ..shared.models import format_money as format_money
from ..shared.models import mask_account_number as mask_account_number
from ..shared.models import mask_card_number as mask_card_number
from ..shared.models import mask_card_references as mask_card_references
from ..shared.models import sanitize_card_text as sanitize_card_text
from ..shared.models import validate_money as validate_money
from ..shared.models import validate_identifier as validate_identifier
from ..tools.contracts import OperationKind, ToolDomain
from ..tools.registry import build_default_tool_registry

BankEnvironment = Literal["simulation", "real", "local", "custom"]
BankToolMode = Literal["read", "write"]
BankTransferType = Literal["account", "phone", "card"]
BankCategoryFilter = Literal["income", "expense"]
BankStatus = Literal[
    "model_error",
    "bank_result",
    "bank_clarify",
    "bank_rejected",
    "bank_error",
    "awaiting_confirmation",
    "operation_completed",
    "operation_uncertain",
]
BankOperationStatus = Literal["draft", "executing", "completed", "rejected", "uncertain", "reconciling"]
BankAction = Literal[
    "get_accounts",
    "get_tariff",
    "get_cards",
    "get_statement",
    "get_autopayments",
    "transfer",
    "create_autopayment",
    "issue_card",
    "freeze_card",
    "block_card",
    "reissue_card",
    "close_account",
    "clarify",
    "unsupported",
]


class BankServiceError(Exception):
    """Обозначает базовую ошибку обращения к банковскому адаптеру."""


class BankServiceReadError(BankServiceError):
    """Обозначает сбой или недостоверный ответ при чтении банковских данных."""


class BankServiceRejectionError(BankServiceError):
    """Обозначает явный отказ банка на изменяющую операцию с кодом 4xx."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        """Сохраняет санитизированную причину отказа и HTTP-статус при наличии.

        Аргументы:
            message: Безопасное пояснение причины отказа для пользователя.
            status_code: HTTP-код ответа 4xx или ``None`` при внутренней проверке.
        """
        super().__init__(message)
        self.status_code = status_code


class BankServiceAmbiguousError(BankServiceError):
    """Обозначает неопределённый итог изменяющей операции после отправки."""


_RECEIPT_PRESERVED_FIELDS = frozenset(
    {
        "transaction_id",
        "from_account_id",
        "to_account_id",
        "account_id",
        "status",
        "transfer_type",
        "amount",
        "destination",
        "idempotency_key",
    }
)


def sanitize_signed_receipt(signed_receipt: dict[str, Any], *, transfer_type: str) -> dict[str, Any]:
    """Возвращает копию подписанной квитанции с маскированием номеров карт после верификации.

    Аргументы:
        signed_receipt: Проверенный словарь квитанции банка.
        transfer_type: Тип перевода (``account``, ``phone`` или ``card``).

    Возвращает:
        Глубокую копию квитанции без открытых номеров банковских карт.
    """
    copied = copy.deepcopy(signed_receipt)
    receipt = copied.get("receipt")
    if isinstance(receipt, dict) and isinstance(receipt.get("data"), dict):
        data_section = receipt["data"]
        dest_val = data_section.get("destination")
        if dest_val is not None:
            if transfer_type == "card":
                data_section["destination"] = mask_card_number(dest_val)
            elif isinstance(dest_val, str):
                data_section["destination"] = sanitize_card_text(dest_val)
        for key, value in list(data_section.items()):
            if key not in _RECEIPT_PRESERVED_FIELDS and isinstance(value, str):
                data_section[key] = sanitize_card_text(value)
    return copied


@dataclass(frozen=True, slots=True)
class BankAdapterCapabilities:
    """Описывает поддерживаемые возможности конкретного банковского адаптера."""

    supports_accounts: bool = True
    supports_tariff: bool = True
    supports_cards: bool = True
    supports_transactions: bool = True
    supports_autopayments: bool = True
    supports_transfers: bool = True
    supports_card_issue: bool = True
    supports_card_freeze: bool = True
    supports_card_block: bool = True
    supports_card_reissue: bool = True
    supports_account_close: bool = True
    supports_idempotent_transfers: bool = True
    supports_idempotent_autopayments: bool = True
    supports_signed_transfer_receipt: bool = True
    supports_signed_close_receipt: bool = True
    supports_reconcile_transfers: bool = True
    supports_reconcile_autopayments: bool = True
    supports_reconcile_account_close: bool = True
    supported_autopayment_schedules: tuple[str, ...] = ("monthly", "weekly")
    supports_autopayment_timezone: bool = False
    supports_autopayment_limit_amount: bool = False
    supports_autopayment_stop_rule: bool = False
    supports_autopayment_end_date: bool = False

    def supports_tool(self, spec: "BankToolSpec") -> bool:
        """Сообщает, поддерживает ли адаптер указанный инструмент из реестра.

        Аргументы:
            spec: Описание инструмента из ``BANK_TOOL_REGISTRY``.

        Возвращает:
            ``True``, если требуемая возможность включена у адаптера.
        """
        return bool(getattr(self, spec.required_capability, False))


@dataclass(frozen=True, slots=True)
class BankToolSpec:
    """Описывает политику безопасности, идемпотентность и сверку инструмента."""

    name: str
    mode: BankToolMode
    requires_confirmation: bool
    supports_idempotency: bool
    supports_reconcile: bool
    required_capability: str
    description: str


def _build_bank_tool_registry() -> dict[str, BankToolSpec]:
    """Строит карту банковских инструментов на базе единого реестра ``ToolRegistry``."""
    unified = build_default_tool_registry()
    registry: dict[str, BankToolSpec] = {}
    for spec in unified.list_tools(domain=ToolDomain.BANK):
        if spec.name == "get_capabilities":
            continue
        required_capability = spec.required_capabilities[0] if spec.required_capabilities else ""
        registry[spec.name] = BankToolSpec(
            name=spec.name,
            mode="write" if spec.operation_kind in (OperationKind.WRITE, OperationKind.CANCEL) else "read",
            requires_confirmation=spec.requires_confirmation,
            supports_idempotency=bool(spec.retry_policy.idempotent),
            supports_reconcile=bool(spec.retry_policy.supports_reconcile),
            required_capability=required_capability,
            description=spec.description,
        )
    return registry


BANK_TOOL_REGISTRY: dict[str, BankToolSpec] = _build_bank_tool_registry()


@dataclass(frozen=True, slots=True)
class BankAccount:
    """Хранит нормализованные сведения о банковском счёте клиента."""

    id: str
    client_id: str
    account_number: str
    balance: Decimal
    currency: str
    tariff_id: str
    status: str
    created_at: str | None = None

    def __post_init__(self) -> None:
        """Проверяет идентификаторы и точность баланса счёта."""
        object.__setattr__(self, "id", validate_identifier(self.id, field_name="account.id"))
        object.__setattr__(self, "client_id", validate_identifier(self.client_id, field_name="account.client_id"))
        object.__setattr__(
            self,
            "balance",
            validate_money(self.balance, require_positive=False, allow_more_decimals=True),
        )


@dataclass(frozen=True, slots=True)
class BankTariff:
    """Хранит параметры тарифа и лимитов банковского счёта."""

    id: str
    name: str
    service_cost: Decimal
    non_sbp_limit: Decimal
    sbp_limit: Decimal
    cash_withdrawal_limit: Decimal
    cash_withdrawal_fee: Decimal
    transfer_over_limit_fee_percent: Decimal
    deposit_fee: Decimal

    def __post_init__(self) -> None:
        """Приводит числовые поля тарифа к точному Decimal."""
        for attr in (
            "service_cost",
            "non_sbp_limit",
            "sbp_limit",
            "cash_withdrawal_limit",
            "cash_withdrawal_fee",
            "transfer_over_limit_fee_percent",
            "deposit_fee",
        ):
            object.__setattr__(
                self,
                attr,
                validate_money(getattr(self, attr), require_positive=False, allow_more_decimals=True),
            )


@dataclass(frozen=True, slots=True)
class BankCard:
    """Хранит сведения о карте с обязательным маскированием её номера."""

    id: str
    account_id: str
    card_number: str
    status: str
    created_at: str | None = None

    def __post_init__(self) -> None:
        """Проверяет идентификаторы и маскирует номер карты сразу при создании объекта."""
        object.__setattr__(self, "id", validate_identifier(self.id, field_name="card.id"))
        object.__setattr__(self, "account_id", validate_identifier(self.account_id, field_name="card.account_id"))
        object.__setattr__(self, "card_number", mask_card_number(self.card_number))


@dataclass(frozen=True, slots=True)
class BankTransaction:
    """Хранит нормализованную запись банковской транзакции."""

    id: str
    account_id: str
    category: str
    operation_type: str
    amount: Decimal
    commission: Decimal
    description: str | None
    status: str
    date: dt.date | None = None
    time: str | None = None
    client_id: str | None = None
    idempotency_key: str | None = None
    counterparty_account_id: str | None = None
    counterparty_scope: Literal["own", "external", "unknown"] = "unknown"

    def __post_init__(self) -> None:
        """Проверяет идентификаторы, точность суммы и комиссии транзакции."""
        object.__setattr__(self, "id", validate_identifier(self.id, field_name="transaction.id"))
        object.__setattr__(
            self,
            "account_id",
            validate_identifier(self.account_id, field_name="transaction.account_id"),
        )
        object.__setattr__(
            self,
            "amount",
            validate_money(self.amount, require_positive=False, allow_more_decimals=True),
        )
        object.__setattr__(
            self,
            "commission",
            validate_money(self.commission, require_positive=False, allow_more_decimals=True),
        )
        if self.client_id is not None:
            object.__setattr__(
                self,
                "client_id",
                validate_identifier(self.client_id, field_name="transaction.client_id"),
            )
        if self.idempotency_key is not None:
            object.__setattr__(
                self,
                "idempotency_key",
                validate_identifier(self.idempotency_key, field_name="transaction.idempotency_key"),
            )
        if self.counterparty_account_id is not None:
            object.__setattr__(
                self,
                "counterparty_account_id",
                validate_identifier(self.counterparty_account_id, field_name="transaction.counterparty_account_id"),
            )
        if self.counterparty_scope not in ("own", "external", "unknown"):
            raise ValueError("Неизвестный вид принадлежности встречного счёта.")


@dataclass(frozen=True, slots=True)
class BankAutoPayment:
    """Хранит параметры регулярного автоплатежа счёта."""

    id: str
    account_id: str
    amount: Decimal
    recipient: str
    schedule: str
    next_payment_date: dt.date
    is_active: bool = True
    first_payment_date: dt.date | None = None

    def __post_init__(self) -> None:
        """Проверяет идентификаторы и сумму автоплатежа."""
        object.__setattr__(self, "id", validate_identifier(self.id, field_name="autopayment.id"))
        object.__setattr__(
            self,
            "account_id",
            validate_identifier(self.account_id, field_name="autopayment.account_id"),
        )
        object.__setattr__(
            self,
            "amount",
            validate_money(self.amount, require_positive=True, allow_more_decimals=True),
        )


@dataclass(frozen=True, slots=True)
class BankTransferResult:
    """Описывает подтверждённый результат перевода средств."""

    status: str
    transaction_id: str
    signed_receipt: dict[str, Any]
    receipt_verified: bool
    receipt_id: str | None = None


@dataclass(frozen=True, slots=True)
class BankCloseAccountResult:
    """Описывает подтверждённый результат закрытия банковского счёта."""

    status: str
    account_id: str
    signed_receipt: dict[str, Any]
    receipt_verified: bool
    receipt_id: str | None = None


@dataclass(frozen=True, slots=True)
class BankCardActionResult:
    """Описывает подтверждённый результат блокировки или заморозки карты."""

    status: str
    message: str
    card_id: str | None = None


@runtime_checkable
class BankService(Protocol):
    """Определяет единый контракт банковского адаптера для подграфа рантайма."""

    @property
    def connection_id(self) -> str:
        """Возвращает устойчивый идентификатор настроенного подключения к банку."""

    @property
    def environment(self) -> BankEnvironment:
        """Возвращает признак учебной или реальной среды подключения."""

    @property
    def capabilities(self) -> BankAdapterCapabilities:
        """Возвращает карту поддерживаемых операций и параметров адаптера."""

    def get_accounts(self, client_id: str) -> tuple[BankAccount, ...]:
        """Возвращает все счета указанного клиента.

        Аргументы:
            client_id: Доверенный идентификатор клиента.

        Возвращает:
            Кортеж счетов клиента.

        Вызывает:
            BankServiceReadError: Не удалось получить или проверить счета клиента.
        """

    def get_tariff(self, account_id: str) -> BankTariff:
        """Возвращает тариф указанного счёта.

        Аргументы:
            account_id: Идентификатор счёта клиента.

        Возвращает:
            Тариф и лимиты счёта.

        Вызывает:
            BankServiceReadError: Не удалось получить или проверить тариф счёта.
        """

    def get_cards(self, account_id: str) -> tuple[BankCard, ...]:
        """Возвращает карты указанного счёта с маскированными номерами.

        Аргументы:
            account_id: Идентификатор счёта клиента.

        Возвращает:
            Кортеж карт счёта.

        Вызывает:
            BankServiceReadError: Не удалось получить или проверить список карт.
        """

    def get_transactions(self, account_id: str) -> tuple[BankTransaction, ...]:
        """Возвращает транзакции указанного счёта.

        Аргументы:
            account_id: Идентификатор счёта клиента.

        Возвращает:
            Кортеж транзакций счёта.

        Вызывает:
            BankServiceReadError: Не удалось получить или проверить список транзакций.
        """

    def get_autopayments(self, account_id: str) -> tuple[BankAutoPayment, ...]:
        """Возвращает автоплатежи указанного счёта.

        Аргументы:
            account_id: Идентификатор счёта клиента.

        Возвращает:
            Кортеж автоплатежей счёта.

        Вызывает:
            BankServiceReadError: Не удалось получить или проверить список автоплатежей.
        """

    def transfer(
        self,
        *,
        from_account_id: str,
        amount: Decimal,
        transfer_type: BankTransferType,
        destination: str,
        idempotency_key: str,
        to_account_id: str | None = None,
        description: str | None = None,
        is_retry: bool = False,
        receipt_not_before: dt.datetime | None = None,
    ) -> BankTransferResult:
        """Выполняет идемпотентный перевод средств и проверяет квитанцию банка.

        Аргументы:
            from_account_id: Идентификатор счёта списания.
            amount: Сумма перевода в ``Decimal``.
            transfer_type: Способ перевода (``account``, ``phone`` или ``card``).
            destination: Реквизит получателя перевода.
            idempotency_key: Устойчивый ключ идемпотентности операции.
            to_account_id: Необязательный идентификатор собственного целевого счёта.
            description: Необязательное назначение платежа.
            is_retry: Признак повторной попытки сверки ранее отправленного перевода.
            receipt_not_before: Нижняя граница времени выпуска квитанции в UTC.

        Возвращает:
            Подтверждённый результат перевода ``BankTransferResult``.

        Вызывает:
            BankServiceRejectionError: Банк или валидация явно отклонили перевод.
            BankServiceAmbiguousError: Итог перевода не подтверждён однозначно.
        """

    def create_autopayment(
        self,
        *,
        account_id: str,
        amount: Decimal,
        recipient: str,
        schedule: str,
        next_payment_date: dt.date,
        idempotency_key: str,
        is_retry: bool = False,
        receipt_not_before: dt.datetime | None = None,
    ) -> BankAutoPayment:
        """Создаёт регулярный автоплатёж с ключом идемпотентности.

        Аргументы:
            account_id: Идентификатор счёта списания.
            amount: Сумма регулярного списания.
            recipient: Назначение или получатель автоплатежа.
            schedule: Периодичность списания.
            next_payment_date: Дата ближайшего платежа.
            idempotency_key: Устойчивый ключ идемпотентности операции.
            is_retry: Признак повторной отправки при сверке ранее начатой операции.
            receipt_not_before: Нижняя граница времени выпуска квитанции в UTC.

        Возвращает:
            Созданный объект автоплатежа ``BankAutoPayment``.

        Вызывает:
            BankServiceRejectionError: Банк или валидация явно отклонили операцию.
            BankServiceAmbiguousError: Итог создания автоплатежа не подтверждён однозначно.
        """

    def issue_card(self, account_id: str) -> BankCard:
        """Выпускает новую карту для указанного счёта.

        Аргументы:
            account_id: Идентификатор счёта клиента.

        Возвращает:
            Выпущенную карту с маскированным номером.

        Вызывает:
            BankServiceRejectionError: Банк отклонил выпуск карты.
            BankServiceAmbiguousError: Итог выпуска карты не подтверждён однозначно.
        """

    def freeze_card(self, card_id: str) -> BankCardActionResult:
        """Замораживает указанную карту.

        Аргументы:
            card_id: Идентификатор карты клиента.

        Возвращает:
            Результат операции заморозки карты.

        Вызывает:
            BankServiceRejectionError: Банк отклонил заморозку карты.
            BankServiceAmbiguousError: Итог заморозки не подтверждён однозначно.
        """

    def block_card(self, card_id: str) -> BankCardActionResult:
        """Блокирует указанную карту без возможности разблокировки.

        Аргументы:
            card_id: Идентификатор карты клиента.

        Возвращает:
            Результат операции блокировки карты.

        Вызывает:
            BankServiceRejectionError: Банк отклонил блокировку карты.
            BankServiceAmbiguousError: Итог блокировки не подтверждён однозначно.
        """

    def reissue_card(self, card_id: str, *, account_id: str | None = None) -> BankCard:
        """Перевыпускает карту с блокировкой прежней.

        Аргументы:
            card_id: Идентификатор перевыпускаемой карты.
            account_id: Необязательный ожидаемый идентификатор счёта карты.

        Возвращает:
            Новую карту с маскированным номером.

        Вызывает:
            BankServiceRejectionError: Банк отклонил перевыпуск карты.
            BankServiceAmbiguousError: Итог перевыпуска не подтверждён однозначно.
        """

    def close_account(
        self,
        account_id: str,
        *,
        is_retry: bool = False,
        receipt_not_before: dt.datetime | None = None,
        idempotency_key: str | None = None,
    ) -> BankCloseAccountResult:
        """Закрывает счёт с нулевым балансом и проверяет квитанцию банка.

        Аргументы:
            account_id: Идентификатор закрываемого счёта.
            is_retry: Признак повторной проверки ранее отправленного закрытия.
            receipt_not_before: Нижняя граница времени выпуска квитанции в UTC.
            idempotency_key: Необязательный устойчивый ключ идемпотентности операции.

        Возвращает:
            Подтверждённый результат закрытия счёта ``BankCloseAccountResult``.

        Вызывает:
            BankServiceRejectionError: Банк отклонил закрытие счёта.
            BankServiceAmbiguousError: Итог закрытия счёта не подтверждён однозначно.
        """


@runtime_checkable
class BankModel(Protocol):
    """Определяет вызов модели для разбора банковского намерения по JSON-схеме."""

    def generate_structured(
        self,
        instruction: str,
        message: str,
        *,
        response_schema: dict[str, Any],
    ) -> str:
        """Возвращает JSON-строку, соответствующую переданной схеме."""


class BankIntent(BaseModel):
    """Проверяет структуру банковского намерения без подстановки владельца и без потерь отказов."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    action: BankAction
    account_id: str | None = Field(default=None, max_length=512)
    card_id: str | None = Field(default=None, max_length=512)
    to_account_id: str | None = Field(default=None, max_length=512)
    transfer_type: BankTransferType | None = None
    destination: str | None = Field(default=None, max_length=256)
    amount: str | None = Field(default=None, max_length=64)
    currency: str | None = Field(default=None, max_length=16)
    description: str | None = Field(default=None, max_length=300)
    date_from: str | None = Field(default=None, max_length=32)
    date_to: str | None = Field(default=None, max_length=32)
    category: BankCategoryFilter | None = None
    recipient: str | None = Field(default=None, max_length=256)
    schedule: str | None = Field(default=None, max_length=64)
    next_payment_date: str | None = Field(default=None, max_length=32)
    timezone: str | None = Field(default=None, max_length=64)
    limit_amount: str | None = Field(default=None, max_length=64)
    stop_rule: str | None = Field(default=None, max_length=128)
    end_date: str | None = Field(default=None, max_length=32)
    clarification_question: str | None = Field(default=None, min_length=1, max_length=1000)

    @model_validator(mode="before")
    @classmethod
    def _normalize_blank_strings(cls, data: Any) -> Any:
        """Нормализует пустые и пробельные строки в ``None`` для всех полей, кроме ``action``."""
        if not isinstance(data, dict):
            return data
        normalized = dict(data)
        for key, value in normalized.items():
            if key != "action" and isinstance(value, str) and not value.strip():
                normalized[key] = None
        return normalized

    @model_validator(mode="after")
    def _validate_clarification(self) -> "BankIntent":
        """Требует непустой вопрос пользователю при выборе уточняющего действия."""
        if self.action == "clarify" and self.clarification_question is None:
            raise ValueError("Для действия clarify требуется текст вопроса пользователю.")
        return self


BANK_INTENT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["action"],
    "properties": {
        "action": {
            "type": "string",
            "enum": [
                "get_accounts",
                "get_tariff",
                "get_cards",
                "get_statement",
                "get_autopayments",
                "transfer",
                "create_autopayment",
                "issue_card",
                "freeze_card",
                "block_card",
                "reissue_card",
                "close_account",
                "clarify",
                "unsupported",
            ],
        },
        "account_id": {"type": "string"},
        "card_id": {"type": "string"},
        "to_account_id": {"type": "string"},
        "transfer_type": {"type": "string", "enum": ["account", "phone", "card"]},
        "destination": {"type": "string"},
        "amount": {"type": "string"},
        "currency": {"type": "string"},
        "description": {"type": "string"},
        "date_from": {"type": "string"},
        "date_to": {"type": "string"},
        "category": {"type": "string", "enum": ["income", "expense"]},
        "recipient": {"type": "string"},
        "schedule": {"type": "string"},
        "next_payment_date": {"type": "string"},
        "timezone": {"type": "string"},
        "limit_amount": {"type": "string"},
        "stop_rule": {"type": "string"},
        "end_date": {"type": "string"},
        "clarification_question": {"type": "string"},
    },
    "additionalProperties": False,
}


@dataclass(frozen=True, slots=True)
class BankOperationRecord:
    """Хранит снимок состояния банковской операции и параметры для идемпотентного повтора."""

    operation_id: str
    thread_id: str
    client_id: str
    action: str
    connection_id: str
    environment: BankEnvironment
    idempotency_key: str
    draft_hash: str
    execution_params: dict[str, Any]
    display: dict[str, Any]
    confirmation: dict[str, Any]
    supports_idempotency: bool
    supports_reconcile: bool
    status: BankOperationStatus
    attempt_count: int
    created_at: str
    expires_at: str
    updated_at: str
    external_id: str | None = None
    result_payload: dict[str, Any] | None = None
    error_message: str | None = None
    pending_request_until: str | None = None
