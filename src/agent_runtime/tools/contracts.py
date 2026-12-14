"""Определяет строгие контракты, перечисления, политики и схемы входов/выходов инструментов."""

from __future__ import annotations

from dataclasses import dataclass, field
import datetime as dt
from datetime import UTC
from decimal import Decimal, InvalidOperation
from enum import Enum
import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator

from ..privacy.models import SAFE_PLACEHOLDERS, TOKEN_REGEX
from ..privacy.policies import REDACTED_TAG_REGEX
from ..shared.models import validate_identifier, validate_money

_MAX_SAFE_TEXT_LENGTH = 512
_MAX_QUANTITY = 1_000_000_000
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_MULTILINE_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class ToolDomain(str, Enum):
    """Перечисляет поддерживаемые финансовые домены общего слоя инструментов."""

    BANK = "bank"
    INVEST = "invest"
    DIGITAL = "digital"
    ANALYTICS = "analytics"


class OperationKind(str, Enum):
    """Классифицирует тип операции с точки зрения изменения состояния и допуска при read-only."""

    READ = "read"
    PREPARE = "prepare"
    WRITE = "write"
    CANCEL = "cancel"
    RECONCILE = "reconcile"


class OperationLifecycleState(str, Enum):
    """Унифицирует жизненный цикл операций, поручений и смарт-контрактов по всем доменам."""

    DRAFT = "draft"
    AWAITING_CONFIRMATION = "awaiting_confirmation"
    PENDING = "pending"
    EXECUTING = "executing"
    RECONCILING = "reconciling"
    UNCERTAIN = "uncertain"
    PARTIAL = "partial"
    COMPLETED = "completed"
    REJECTED = "rejected"
    CANCELLED = "cancelled"
    EXPIRED = "expired"
    FAILED = "failed"


_LIFECYCLE_STATE_MAP: dict[str, OperationLifecycleState] = {
    "draft": OperationLifecycleState.DRAFT,
    "awaiting_confirmation": OperationLifecycleState.AWAITING_CONFIRMATION,
    "pending_confirmation": OperationLifecycleState.AWAITING_CONFIRMATION,
    "pending": OperationLifecycleState.PENDING,
    "open": OperationLifecycleState.PENDING,
    "reserved": OperationLifecycleState.PENDING,
    "awaiting_events": OperationLifecycleState.PENDING,
    "awaiting_execution": OperationLifecycleState.PENDING,
    "executing": OperationLifecycleState.EXECUTING,
    "sending": OperationLifecycleState.EXECUTING,
    "processing": OperationLifecycleState.EXECUTING,
    "in_progress": OperationLifecycleState.EXECUTING,
    "reconciling": OperationLifecycleState.RECONCILING,
    "uncertain": OperationLifecycleState.UNCERTAIN,
    "operation_uncertain": OperationLifecycleState.UNCERTAIN,
    "partially_filled": OperationLifecycleState.PARTIAL,
    "partial": OperationLifecycleState.PARTIAL,
    "completed": OperationLifecycleState.COMPLETED,
    "operation_completed": OperationLifecycleState.COMPLETED,
    "success": OperationLifecycleState.COMPLETED,
    "succeeded": OperationLifecycleState.COMPLETED,
    "filled": OperationLifecycleState.COMPLETED,
    "executed": OperationLifecycleState.COMPLETED,
    "settled": OperationLifecycleState.COMPLETED,
    "closed": OperationLifecycleState.COMPLETED,
    "rejected": OperationLifecycleState.REJECTED,
    "operation_rejected": OperationLifecycleState.REJECTED,
    "declined": OperationLifecycleState.REJECTED,
    "denied": OperationLifecycleState.REJECTED,
    "cancelled": OperationLifecycleState.CANCELLED,
    "canceled": OperationLifecycleState.CANCELLED,
    "operation_cancelled": OperationLifecycleState.CANCELLED,
    "expired": OperationLifecycleState.EXPIRED,
    "failed": OperationLifecycleState.FAILED,
    "error": OperationLifecycleState.FAILED,
}


def normalize_lifecycle_state(status: object) -> OperationLifecycleState:
    """Преобразует доменный статус операции, поручения или контракта в ``OperationLifecycleState``.

    Аргументы:
        status: Исходный статус в виде строки или ``OperationLifecycleState``.

    Возвращает:
        Нормализованное состояние ``OperationLifecycleState``.

    Вызывает:
        ValueError: Статус пустой, имеет неверный тип или не относится к известному состоянию.
    """
    if isinstance(status, OperationLifecycleState):
        return status
    if not isinstance(status, str):
        raise ValueError("Статус жизненного цикла операции должен быть строкой.")
    normalized = status.strip().lower()
    if normalized not in _LIFECYCLE_STATE_MAP:
        raise ValueError("Неизвестный статус жизненного цикла операции.")
    return _LIFECYCLE_STATE_MAP[normalized]


def _has_forbidden_redaction_marker(value: str) -> bool:
    """Проверяет наличие необратимых плейсхолдеров редактирования ПДн и секретов."""
    if any(placeholder in value for placeholder in SAFE_PLACEHOLDERS):
        return True
    return REDACTED_TAG_REGEX.search(value) is not None


def _validate_strict_identifier(value: object) -> str:
    """Проверяет строгий технический идентификатор без токенов ПДн и плейсхолдеров."""
    cleaned = validate_identifier(value, field_name="identifier")
    if TOKEN_REGEX.search(cleaned) is not None or _has_forbidden_redaction_marker(cleaned):
        raise ValueError("Технический идентификатор не должен содержать токены ПДн или маркеры редактирования.")
    return cleaned


def _validate_resource_identifier(value: object) -> str:
    """Проверяет идентификатор ресурса, допуская обратимый токен ПДн до восстановления."""
    cleaned = validate_identifier(value, field_name="resource_id")
    if _has_forbidden_redaction_marker(cleaned):
        raise ValueError("Идентификатор ресурса содержит необратимый маркер редактирования.")
    return cleaned


def _validate_sensitive_text(value: object) -> str:
    """Проверяет чувствительный текстовый реквизит без управляющих символов и масок редактирования."""
    if not isinstance(value, str):
        raise ValueError("Реквизит должен быть строкой.")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > _MAX_SAFE_TEXT_LENGTH:
        raise ValueError(f"Реквизит должен содержать от 1 до {_MAX_SAFE_TEXT_LENGTH} символов.")
    if _CONTROL_CHARS_RE.search(cleaned) is not None:
        raise ValueError("Реквизит содержит недопустимые управляющие символы.")
    if _has_forbidden_redaction_marker(cleaned):
        raise ValueError("Реквизит содержит необратимый маркер редактирования и не может быть передан провайдеру.")
    return cleaned


def _validate_plain_text(value: object) -> str:
    """Проверяет обычный однострочный или многострочный текст без опасных управляющих символов."""
    if not isinstance(value, str):
        raise ValueError("Текстовое поле должно быть строкой.")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > _MAX_SAFE_TEXT_LENGTH:
        raise ValueError(f"Текстовое поле должно содержать от 1 до {_MAX_SAFE_TEXT_LENGTH} символов.")
    if _MULTILINE_CONTROL_CHARS_RE.search(cleaned) is not None:
        raise ValueError("Текстовое поле содержит недопустимые управляющие символы.")
    return cleaned


def _validate_currency_code(value: object) -> str:
    """Проверяет трёхбуквенный код валюты в верхнем регистре (ISO-4217)."""
    if not isinstance(value, str):
        raise ValueError("Код валюты должен быть строкой из трёх заглавных латинских букв.")
    cleaned = value.strip()
    if _CURRENCY_RE.fullmatch(cleaned) is None:
        raise ValueError("Код валюты должен состоять ровно из трёх заглавных латинских букв.")
    return cleaned


def _parse_exact_decimal(
    value: object,
    *,
    require_positive: bool,
    allow_negative: bool = False,
    allow_more_decimals: bool = False,
) -> Decimal:
    """Преобразует входное значение в точный ``Decimal``, явно отклоняя ``float`` и ``bool``."""
    if isinstance(value, (bool, float)) or value is None:
        raise ValueError("Денежная сумма не допускает типы float, bool или None и должна быть точным Decimal.")
    if isinstance(value, Decimal):
        parsed = value
    elif isinstance(value, int):
        parsed = Decimal(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("Денежная сумма не может быть пустой строкой.")
        try:
            parsed = Decimal(text)
        except InvalidOperation:
            raise ValueError("Некорректный строковый формат денежной суммы.") from None
    else:
        raise ValueError("Денежная сумма должна передаваться как Decimal, int или десятичная строка.")

    if not parsed.is_finite():
        raise ValueError("Денежная сумма должна быть конечным числом.")
    if allow_negative:
        magnitude = validate_money(
            parsed.copy_abs(),
            require_positive=False,
            allow_more_decimals=allow_more_decimals,
        )
        return magnitude.copy_sign(parsed)
    return validate_money(
        parsed,
        require_positive=require_positive,
        allow_more_decimals=allow_more_decimals,
    )


def _validate_positive_money(value: object) -> Decimal:
    """Проверяет строго положительную денежную сумму в точном ``Decimal``."""
    return _parse_exact_decimal(value, require_positive=True, allow_more_decimals=False)


def _validate_non_negative_money(value: object) -> Decimal:
    """Проверяет неотрицательную денежную сумму в точном ``Decimal``."""
    return _parse_exact_decimal(value, require_positive=False, allow_more_decimals=False)


def _validate_signed_money(value: object) -> Decimal:
    """Проверяет знаковую денежную величину в точном ``Decimal``."""
    return _parse_exact_decimal(value, require_positive=False, allow_negative=True, allow_more_decimals=False)


def _validate_non_negative_rate(value: object) -> Decimal:
    """Проверяет неотрицательную ставку или тарифную величину в точном ``Decimal``."""
    return _parse_exact_decimal(value, require_positive=False, allow_more_decimals=True)


def _validate_strict_positive_int(value: object) -> int:
    """Проверяет строго положительное целое число (``>= 1``), отклоняя ``bool``, ``float`` и строки."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("Значение должно быть целым числом int без bool, float и строк.")
    if value < 1 or value > _MAX_QUANTITY:
        raise ValueError(f"Целое значение должно находиться в диапазоне от 1 до {_MAX_QUANTITY}.")
    return value


def _validate_strict_non_negative_int(value: object) -> int:
    """Проверяет неотрицательное целое число (``>= 0``), отклоняя ``bool``, ``float`` и строки."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("Значение должно быть целым числом int без bool, float и строк.")
    if value < 0 or value > _MAX_QUANTITY:
        raise ValueError(f"Целое значение должно находиться в диапазоне от 0 до {_MAX_QUANTITY}.")
    return value


def _validate_aware_datetime(value: object) -> dt.datetime:
    """Проверяет дату и время с обязательным часовым поясом и нормализует их в UTC."""
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        try:
            parsed = dt.datetime.fromisoformat(text)
        except ValueError:
            raise ValueError("Некорректный формат даты и времени ISO-8601.") from None
    elif isinstance(value, dt.datetime):
        parsed = value
    else:
        raise ValueError("Дата и время должны быть объектом datetime или строкой ISO-8601.")
    if parsed.tzinfo is None:
        raise ValueError("Дата и время должны содержать часовой пояс.")
    return parsed.astimezone(UTC)


StrictIdentifier = Annotated[str, BeforeValidator(_validate_strict_identifier)]
ResourceIdentifier = Annotated[str, BeforeValidator(_validate_resource_identifier)]
SensitiveText = Annotated[str, BeforeValidator(_validate_sensitive_text)]
PlainText = Annotated[str, BeforeValidator(_validate_plain_text)]
CurrencyCode = Annotated[str, BeforeValidator(_validate_currency_code)]
PositiveMoneyDecimal = Annotated[Decimal, BeforeValidator(_validate_positive_money)]
NonNegativeMoneyDecimal = Annotated[Decimal, BeforeValidator(_validate_non_negative_money)]
SignedMoneyDecimal = Annotated[Decimal, BeforeValidator(_validate_signed_money)]
NonNegativeRateDecimal = Annotated[Decimal, BeforeValidator(_validate_non_negative_rate)]
StrictPositiveInt = Annotated[int, BeforeValidator(_validate_strict_positive_int)]
StrictNonNegativeInt = Annotated[int, BeforeValidator(_validate_strict_non_negative_int)]
AwareDateTime = Annotated[dt.datetime, BeforeValidator(_validate_aware_datetime)]


class StrictToolModel(BaseModel):
    """Определяет общую строгую конфигурацию Pydantic-схем входов и выходов инструментов."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, arbitrary_types_allowed=False)


@dataclass(frozen=True, slots=True)
class DataDisclosurePolicy:
    """Задаёт политику раскрытия чувствительных полей адаптеру и защиты результатов."""

    sensitive_input_fields: tuple[str, ...] = ()
    depersonalize_output: bool = True
    mask_fields: tuple[str, ...] = ()
    redact_in_audit: tuple[str, ...] = ()
    untrusted_external_data: bool = True
    requires_explicit_privacy_consent: bool = False


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """Описывает правила идемпотентности, повторов и безопасной сверки инструмента."""

    idempotent: bool = False
    requires_idempotency_key: bool = False
    safe_automatic_retry: bool = False
    supports_reconcile: bool = False
    read_only_reconcile_only: bool = False
    max_attempts: int = 1
    bind_retry_to_origin_connection: bool = True


@dataclass(frozen=True, slots=True)
class ToolExecutionConstraints:
    """Фиксирует инварианты допуска и границы исполнения инструмента."""

    require_owner_match: bool = True
    require_active_connection: bool = True
    disallow_read_only_connection: bool = False
    allowed_environments: tuple[str, ...] | None = None
    max_amount: Decimal | None = None
    timeout_seconds: float = 10.0
    requires_fresh_quote: bool = False
    requires_contract_hash: bool = False
    disambiguate_by_capabilities: bool = False


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Определяет неизменяемую спецификацию зарегистрированного финансового инструмента."""

    tool_id: str
    domain: ToolDomain
    name: str
    version: str
    description: str
    input_model: type[BaseModel]
    output_model: type[BaseModel]
    operation_kind: OperationKind
    has_financial_effect: bool
    required_permissions: tuple[str, ...]
    required_capabilities: tuple[str, ...]
    requires_confirmation: bool
    disclosure_policy: DataDisclosurePolicy = field(default_factory=DataDisclosurePolicy)
    retry_policy: RetryPolicy = field(default_factory=RetryPolicy)
    constraints: ToolExecutionConstraints = field(default_factory=ToolExecutionConstraints)
    confirmation_binding_fields: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Проверяет корректность идентификаторов, моделей и инвариантов безопасности."""
        _validate_strict_identifier(self.tool_id)
        _validate_strict_identifier(self.name)
        if not isinstance(self.domain, ToolDomain):
            object.__setattr__(self, "domain", ToolDomain(self.domain))
        if not isinstance(self.operation_kind, OperationKind):
            object.__setattr__(self, "operation_kind", OperationKind(self.operation_kind))
        if not isinstance(self.input_model, type) or not issubclass(self.input_model, BaseModel):
            raise ValueError("Поле input_model должно быть подклассом pydantic.BaseModel.")
        if not isinstance(self.output_model, type) or not issubclass(self.output_model, BaseModel):
            raise ValueError("Поле output_model должно быть подклассом pydantic.BaseModel.")
        if self.has_financial_effect and self.operation_kind == OperationKind.READ:
            raise ValueError("Операция чтения не может иметь финансовый эффект.")


# ---------------------------------------------------------------------------
# Общие вложенные модели вывода
# ---------------------------------------------------------------------------


class FundingAccountItem(StrictToolModel):
    """Описывает рублёвый или валютный банковский счёт финансирования с маскированным номером."""

    id: StrictIdentifier
    client_id: StrictIdentifier
    account_number: str = Field(min_length=4, max_length=64)
    balance: NonNegativeMoneyDecimal
    currency: CurrencyCode = "RUB"
    status: PlainText


# ---------------------------------------------------------------------------
# Модели домена BANK (13 операций)
# ---------------------------------------------------------------------------


class BankAccountItem(StrictToolModel):
    """Описывает нормализованный банковский счёт клиента."""

    id: StrictIdentifier
    client_id: StrictIdentifier
    account_number: str = Field(min_length=4, max_length=64)
    account_number_hash: str | None = None
    balance: NonNegativeMoneyDecimal
    currency: CurrencyCode
    tariff_id: str = Field(max_length=128)
    status: PlainText
    created_at: str | None = None


class BankTariffItem(StrictToolModel):
    """Описывает параметры тарифа и лимитов банковского счёта."""

    id: StrictIdentifier
    name: PlainText
    service_cost: NonNegativeRateDecimal
    non_sbp_limit: NonNegativeRateDecimal
    sbp_limit: NonNegativeRateDecimal
    cash_withdrawal_limit: NonNegativeRateDecimal
    cash_withdrawal_fee: NonNegativeRateDecimal
    transfer_over_limit_fee_percent: NonNegativeRateDecimal
    deposit_fee: NonNegativeRateDecimal


class BankCardItem(StrictToolModel):
    """Описывает банковскую карту с маскированным номером."""

    id: StrictIdentifier
    account_id: StrictIdentifier
    card_number: str = Field(min_length=4, max_length=64)
    status: PlainText
    created_at: str | None = None


class BankTransactionItem(StrictToolModel):
    """Описывает банковскую транзакцию."""

    id: StrictIdentifier
    account_id: StrictIdentifier
    category: str
    operation_type: str
    amount: NonNegativeMoneyDecimal
    commission: NonNegativeMoneyDecimal
    description: str | None = None
    status: str
    date: dt.date | None = None
    time: str | None = None


class BankAutoPaymentItem(StrictToolModel):
    """Описывает регулярный банковский автоплатёж."""

    id: StrictIdentifier
    account_id: StrictIdentifier
    amount: PositiveMoneyDecimal
    recipient: str = Field(min_length=1, max_length=256)
    schedule: PlainText
    next_payment_date: dt.date
    is_active: bool = True
    first_payment_date: dt.date | None = None


class GetBankCapabilitiesInput(StrictToolModel):
    """Запрашивает поддерживаемые возможности банковского подключения."""

    client_id: StrictIdentifier
    connection_id: StrictIdentifier | None = None


class GetBankCapabilitiesOutput(StrictToolModel):
    """Возвращает карту возможностей банковского подключения."""

    capabilities: dict[str, bool]
    supported_autopayment_schedules: tuple[str, ...]
    read_only: bool
    actions: tuple[str, ...]
    environment: str | None = None
    connection_id: str | None = None
    provider_id: str | None = None


class GetBankAccountsInput(StrictToolModel):
    """Запрашивает список счетов владельца."""

    client_id: StrictIdentifier
    connection_id: StrictIdentifier | None = None


class GetBankAccountsOutput(StrictToolModel):
    """Возвращает список банковских счетов владельца."""

    accounts: tuple[BankAccountItem, ...]


class GetBankTariffInput(StrictToolModel):
    """Запрашивает тариф выбранного банковского счёта."""

    client_id: StrictIdentifier
    account_id: ResourceIdentifier
    connection_id: StrictIdentifier | None = None


class GetBankTariffOutput(StrictToolModel):
    """Возвращает тариф и лимиты счёта."""

    tariff: BankTariffItem


class GetBankCardsInput(StrictToolModel):
    """Запрашивает карты выбранного счёта."""

    client_id: StrictIdentifier
    account_id: ResourceIdentifier
    connection_id: StrictIdentifier | None = None


class GetBankCardsOutput(StrictToolModel):
    """Возвращает маскированный список карт счёта."""

    cards: tuple[BankCardItem, ...]


class GetBankStatementInput(StrictToolModel):
    """Запрашивает выписку счёта с опциональными фильтрами периода и категории."""

    client_id: StrictIdentifier
    account_id: ResourceIdentifier
    date_from: dt.date | None = None
    date_to: dt.date | None = None
    category: Literal["income", "expense"] | None = None
    connection_id: StrictIdentifier | None = None

    @model_validator(mode="after")
    def _validate_period(self) -> "GetBankStatementInput":
        """Проверяет согласованность нижней и верхней границ дат выписки."""
        if self.date_from is not None and self.date_to is not None and self.date_from > self.date_to:
            raise ValueError("Дата начала выписки не может быть позже даты окончания.")
        return self


class GetBankStatementOutput(StrictToolModel):
    """Возвращает транзакции и агрегированные итоги выписки."""

    account_id: StrictIdentifier
    transactions: tuple[BankTransactionItem, ...]
    total_income: NonNegativeMoneyDecimal
    total_expense: NonNegativeMoneyDecimal
    total_commission: NonNegativeMoneyDecimal
    net_flow: SignedMoneyDecimal
    completed_count: StrictNonNegativeInt = 0
    pending_count: StrictNonNegativeInt = 0
    failed_count: StrictNonNegativeInt = 0
    count: StrictNonNegativeInt = 0


class GetBankAutopaymentsInput(StrictToolModel):
    """Запрашивает список автоплатежей счёта."""

    client_id: StrictIdentifier
    account_id: ResourceIdentifier
    connection_id: StrictIdentifier | None = None


class GetBankAutopaymentsOutput(StrictToolModel):
    """Возвращает автоплатежи указанного счёта."""

    autopayments: tuple[BankAutoPaymentItem, ...]


class BankTransferInput(StrictToolModel):
    """Определяет строгую схему параметров банковского перевода."""

    client_id: StrictIdentifier
    from_account_id: ResourceIdentifier
    amount: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    transfer_type: Literal["account", "phone", "card"]
    destination: SensitiveText
    idempotency_key: StrictIdentifier
    to_account_id: ResourceIdentifier | None = None
    description: PlainText | None = None
    is_retry: bool = False
    receipt_not_before: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None

    @model_validator(mode="after")
    def _validate_transfer_consistency(self) -> "BankTransferInput":
        """Запрещает самоперевод и проверяет соответствие типа перевода и целевого счёта."""
        if self.to_account_id is not None:
            if self.to_account_id == self.from_account_id:
                raise ValueError("Перевод на тот же самый счёт запрещён.")
            if self.transfer_type != "account":
                raise ValueError("При указании to_account_id способ перевода должен быть account.")
        return self


class BankTransferOutput(StrictToolModel):
    """Возвращает подтверждённый результат банковского перевода."""

    status: PlainText
    transaction_id: StrictIdentifier
    receipt_verified: bool
    receipt_id: str | None = None
    amount: PositiveMoneyDecimal | None = None
    currency: CurrencyCode | None = None
    signed_receipt: dict[str, Any] | None = None


class CreateAutopaymentInput(StrictToolModel):
    """Определяет строгую схему создания регулярного автоплатежа."""

    client_id: StrictIdentifier
    account_id: ResourceIdentifier
    amount: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    recipient: SensitiveText
    schedule: PlainText
    next_payment_date: dt.date
    idempotency_key: StrictIdentifier
    timezone: PlainText | None = None
    limit_amount: PositiveMoneyDecimal | None = None
    stop_rule: PlainText | None = None
    end_date: dt.date | None = None
    is_retry: bool = False
    receipt_not_before: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None

    @model_validator(mode="after")
    def _validate_dates(self) -> "CreateAutopaymentInput":
        """Проверяет согласованность даты первого и последнего платежей."""
        if self.end_date is not None and self.end_date < self.next_payment_date:
            raise ValueError("Дата окончания автоплатежа не может быть раньше даты следующего платежа.")
        return self


class CreateAutopaymentOutput(StrictToolModel):
    """Возвращает параметры созданного регулярного автоплатежа."""

    autopayment: BankAutoPaymentItem


class IssueCardInput(StrictToolModel):
    """Запрашивает выпуск новой карты к указанному счёту."""

    client_id: StrictIdentifier
    account_id: ResourceIdentifier
    connection_id: StrictIdentifier | None = None


class BankCardResultOutput(StrictToolModel):
    """Возвращает сведения о выпущенной или перевыпущенной карте."""

    card: BankCardItem


class CardActionInput(StrictToolModel):
    """Запрашивает заморозку или постоянную блокировку карты."""

    client_id: StrictIdentifier
    card_id: ResourceIdentifier
    account_id: ResourceIdentifier | None = None
    connection_id: StrictIdentifier | None = None


class CardActionOutput(StrictToolModel):
    """Возвращает результат заморозки или блокировки карты."""

    status: PlainText
    message: PlainText
    card_id: StrictIdentifier | None = None


class ReissueCardInput(StrictToolModel):
    """Запрашивает перевыпуск указанной банковской карты."""

    client_id: StrictIdentifier
    card_id: ResourceIdentifier
    account_id: ResourceIdentifier | None = None
    connection_id: StrictIdentifier | None = None


class CloseAccountInput(StrictToolModel):
    """Запрашивает закрытие банковского счёта с нулевым балансом."""

    client_id: StrictIdentifier
    account_id: ResourceIdentifier
    idempotency_key: StrictIdentifier | None = None
    is_retry: bool = False
    receipt_not_before: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None


class CloseAccountOutput(StrictToolModel):
    """Возвращает подтверждённый результат закрытия банковского счёта."""

    status: PlainText
    account_id: StrictIdentifier
    receipt_verified: bool
    receipt_id: str | None = None
    signed_receipt: dict[str, Any] | None = None


# ---------------------------------------------------------------------------
# Модели домена INVEST (18 операций)
# ---------------------------------------------------------------------------


class InvestProductItem(StrictToolModel):
    """Описывает вклад, накопительный или брокерский счёт клиента."""

    id: StrictIdentifier
    client_id: StrictIdentifier
    status: PlainText
    account_number: str = Field(min_length=4, max_length=64)
    balance: NonNegativeMoneyDecimal
    currency: CurrencyCode = "RUB"
    term_months: StrictPositiveInt | None = None
    interest_rate: NonNegativeRateDecimal | None = None
    strategy_id: StrictIdentifier | None = None
    opened_at: str | None = None
    closed_at: str | None = None
    initial_amount: NonNegativeMoneyDecimal | None = None
    returned_amount: NonNegativeMoneyDecimal | None = None
    monthly_income: SignedMoneyDecimal | None = None
    source_bank_account_id: StrictIdentifier | None = None
    payout_account_id: StrictIdentifier | None = None


class InvestPositionItem(StrictToolModel):
    """Описывает рыночную позицию в инвестиционном портфеле."""

    instrument: StrictIdentifier
    currency: CurrencyCode
    valuation: NonNegativeMoneyDecimal
    quantity: StrictNonNegativeInt | None = None
    as_of: str | None = None


class InvestCatalogStrategyItem(StrictToolModel):
    """Описывает каталожную инвестиционную стратегию."""

    id: StrictIdentifier
    name: PlainText | None = None
    risk_level: PlainText | None = None
    instruments: PlainText | tuple[PlainText, ...] | None = None
    expected_yield: NonNegativeRateDecimal | None = None
    commission_fee: NonNegativeRateDecimal | None = None


class GetInvestCapabilitiesInput(StrictToolModel):
    """Запрашивает возможности инвестиционного и торгового подключений."""

    client_id: StrictIdentifier
    connection_id: StrictIdentifier | None = None


class GetInvestCapabilitiesOutput(StrictToolModel):
    """Возвращает карту возможностей инвестиционного подключения."""

    capabilities: dict[str, bool]
    supported_instruments: tuple[str, ...]
    read_only: bool
    actions: tuple[str, ...]
    environment: str | None = None
    connection_id: str | None = None
    provider_id: str | None = None


class GetInvestPortfolioInput(StrictToolModel):
    """Запрашивает инвестиционный портфель владельца."""

    client_id: StrictIdentifier
    connection_id: StrictIdentifier | None = None


class GetInvestPortfolioOutput(StrictToolModel):
    """Возвращает нормализованный инвестиционный портфель."""

    deposits: tuple[InvestProductItem, ...]
    savings_accounts: tuple[InvestProductItem, ...]
    broker_accounts: tuple[InvestProductItem, ...]
    positions: tuple[InvestPositionItem, ...] = ()


class GetProductTermsInput(StrictToolModel):
    """Запрашивает действующие условия и ставки депозитных продуктов."""

    client_id: StrictIdentifier
    connection_id: StrictIdentifier | None = None


class GetProductTermsOutput(StrictToolModel):
    """Возвращает ставки вкладов по срокам и ставку накопительного счёта."""

    deposit_rates: dict[str, NonNegativeRateDecimal]
    savings_account_rate: NonNegativeRateDecimal


class GetInvestFundingAccountsInput(StrictToolModel):
    """Запрашивает доступные банковские счета для инвестиционных операций."""

    client_id: StrictIdentifier
    connection_id: StrictIdentifier | None = None


class GetFundingAccountsOutput(StrictToolModel):
    """Возвращает список доступных банковских счетов финансирования."""

    accounts: tuple[FundingAccountItem, ...]


class GetInvestStrategiesInput(StrictToolModel):
    """Запрашивает каталог стратегий инвестиционного провайдера."""

    client_id: StrictIdentifier
    connection_id: StrictIdentifier | None = None


class GetInvestStrategiesOutput(StrictToolModel):
    """Возвращает каталог доступных инвестиционных стратегий."""

    strategies: tuple[InvestCatalogStrategyItem, ...]


class OpenDepositInput(StrictToolModel):
    """Определяет параметры открытия вклада."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    from_bank_account_id: ResourceIdentifier
    initial_amount: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    term_months: Annotated[StrictPositiveInt, Field(le=600)]
    expected_rate: NonNegativeRateDecimal
    nonce: StrictIdentifier | None = None
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    sent_at: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None


class OpenDepositOutput(StrictToolModel):
    """Возвращает подтверждённый результат открытия вклада."""

    deposit_id: StrictIdentifier
    from_bank_account_id: StrictIdentifier | None = None
    amount: PositiveMoneyDecimal | None = None
    rate: NonNegativeRateDecimal | None = None
    term_months: StrictPositiveInt | None = None
    account_number: str | None = None
    receipt_id: StrictIdentifier | None = None
    status: OperationLifecycleState = OperationLifecycleState.COMPLETED


class CloseDepositInput(StrictToolModel):
    """Определяет параметры закрытия вклада."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    product_id: ResourceIdentifier
    to_bank_account_id: ResourceIdentifier
    expected_returned_amount: NonNegativeMoneyDecimal
    currency: CurrencyCode = "RUB"
    nonce: StrictIdentifier | None = None
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    sent_at: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None


class CloseDepositOutput(StrictToolModel):
    """Возвращает подтверждённый результат закрытия вклада."""

    deposit_id: StrictIdentifier
    to_bank_account_id: StrictIdentifier | None = None
    returned_amount: NonNegativeMoneyDecimal | None = None
    receipt_id: StrictIdentifier | None = None
    status: OperationLifecycleState = OperationLifecycleState.COMPLETED


class OpenSavingsInput(StrictToolModel):
    """Определяет параметры открытия накопительного счёта."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    from_bank_account_id: ResourceIdentifier
    initial_amount: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    expected_rate: NonNegativeRateDecimal
    nonce: StrictIdentifier | None = None
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    sent_at: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None


class OpenSavingsOutput(StrictToolModel):
    """Возвращает подтверждённый результат открытия накопительного счёта."""

    savings_id: StrictIdentifier
    from_bank_account_id: StrictIdentifier | None = None
    amount: PositiveMoneyDecimal | None = None
    rate: NonNegativeRateDecimal | None = None
    account_number: str | None = None
    receipt_id: StrictIdentifier | None = None
    status: OperationLifecycleState = OperationLifecycleState.COMPLETED


class CloseSavingsInput(StrictToolModel):
    """Определяет параметры закрытия накопительного счёта."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    product_id: ResourceIdentifier
    to_bank_account_id: ResourceIdentifier
    expected_returned_amount: NonNegativeMoneyDecimal
    currency: CurrencyCode = "RUB"
    nonce: StrictIdentifier | None = None
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    sent_at: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None


class CloseSavingsOutput(StrictToolModel):
    """Возвращает подтверждённый результат закрытия накопительного счёта."""

    savings_id: StrictIdentifier
    to_bank_account_id: StrictIdentifier | None = None
    returned_amount: NonNegativeMoneyDecimal | None = None
    receipt_id: StrictIdentifier | None = None
    status: OperationLifecycleState = OperationLifecycleState.COMPLETED


class OpenBrokerAccountInput(StrictToolModel):
    """Определяет параметры открытия брокерского счёта."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    from_bank_account_id: ResourceIdentifier
    initial_amount: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    nonce: StrictIdentifier | None = None
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    sent_at: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None


class OpenBrokerAccountOutput(StrictToolModel):
    """Возвращает подтверждённый результат открытия брокерского счёта."""

    broker_id: StrictIdentifier
    from_bank_account_id: StrictIdentifier | None = None
    amount: PositiveMoneyDecimal | None = None
    account_number: str | None = None
    receipt_id: StrictIdentifier | None = None
    status: OperationLifecycleState = OperationLifecycleState.COMPLETED


class CloseBrokerAccountInput(StrictToolModel):
    """Определяет параметры закрытия брокерского счёта."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    broker_account_id: ResourceIdentifier
    to_bank_account_id: ResourceIdentifier | None = None
    expected_returned_amount: NonNegativeMoneyDecimal
    currency: CurrencyCode = "RUB"
    nonce: StrictIdentifier | None = None
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    sent_at: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None


class CloseBrokerAccountOutput(StrictToolModel):
    """Возвращает результат закрытия брокерского счёта."""

    broker_id: StrictIdentifier
    status: OperationLifecycleState
    receipt_id: StrictIdentifier | None = None
    to_bank_account_id: StrictIdentifier | None = None
    returned_amount: NonNegativeMoneyDecimal | None = None


class SubscribeCatalogStrategyInput(StrictToolModel):
    """Определяет параметры подписки брокерского счёта на каталожную стратегию."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    broker_account_id: ResourceIdentifier
    strategy_id: StrictIdentifier
    previous_strategy_id: StrictIdentifier | None = None
    expected_strategy_terms: dict[str, Any]
    nonce: StrictIdentifier | None = None
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    sent_at: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None


class SubscribeCatalogStrategyOutput(StrictToolModel):
    """Возвращает подтверждённый результат подписки брокерского счёта на стратегию."""

    broker_id: StrictIdentifier
    strategy_id: StrictIdentifier | None = None
    previous_strategy_id: StrictIdentifier | None = None
    strategy_terms: dict[str, Any] | None = None
    receipt_id: StrictIdentifier | None = None
    status: OperationLifecycleState = OperationLifecycleState.COMPLETED


class UnsubscribeCatalogStrategyInput(StrictToolModel):
    """Определяет параметры отписки брокерского счёта от каталожной стратегии."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    broker_account_id: ResourceIdentifier
    previous_strategy_id: StrictIdentifier
    nonce: StrictIdentifier | None = None
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    sent_at: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None


class UnsubscribeCatalogStrategyOutput(StrictToolModel):
    """Возвращает подтверждённый результат отписки брокерского счёта от стратегии."""

    broker_id: StrictIdentifier
    strategy_id: StrictIdentifier | None = None
    previous_strategy_id: StrictIdentifier | None = None
    receipt_id: StrictIdentifier | None = None
    status: OperationLifecycleState = OperationLifecycleState.COMPLETED


class DesignStrategyInput(StrictToolModel):
    """Определяет параметры создания или обновления пользовательской стратегии."""

    client_id: StrictIdentifier
    broker_account_id: ResourceIdentifier
    goal: PlainText
    horizon_months: Annotated[StrictPositiveInt, Field(le=600)]
    liquidity: Literal["low", "medium", "high"]
    instruments: tuple[StrictIdentifier, ...] = Field(min_length=1, max_length=10)
    budget: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    risk: Literal["low", "medium", "high"]
    strategy_id: StrictIdentifier | None = None
    operation_id: StrictIdentifier | None = None
    strategy_action: Literal[
        "design_strategy",
        "revise_strategy",
        "resume_strategy",
        "complete_strategy",
    ] = "design_strategy"
    expected_version: StrictPositiveInt | None = None
    expected_status: PlainText | None = None
    connection_id: StrictIdentifier | None = None


class DesignStrategyOutput(StrictToolModel):
    """Возвращает сформированную и активированную версию инвестиционной стратегии."""

    strategy_id: StrictIdentifier
    version: StrictPositiveInt
    status: PlainText
    broker_account_id: StrictIdentifier
    max_order_amount: PositiveMoneyDecimal
    instruments: tuple[str, ...]
    horizon_ends_at: str


class PauseStrategyInput(StrictToolModel):
    """Запрашивает немедленную приостановку пользовательской стратегии."""

    client_id: StrictIdentifier
    strategy_id: StrictIdentifier
    connection_id: StrictIdentifier | None = None


class PauseStrategyOutput(StrictToolModel):
    """Возвращает обновлённый статус приостановленной стратегии."""

    strategy_id: StrictIdentifier
    status: PlainText
    version: StrictPositiveInt | None = None


class GetQuoteInput(StrictToolModel):
    """Запрашивает котировку и размер лота указанного биржевого инструмента."""

    client_id: StrictIdentifier
    instrument: StrictIdentifier
    now: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None


class GetQuoteOutput(StrictToolModel):
    """Возвращает котировку, лот и окно срока действия цены."""

    instrument: StrictIdentifier
    price: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    lot_size: StrictPositiveInt
    quoted_at: AwareDateTime
    expires_at: AwareDateTime


class CreateOrderInput(StrictToolModel):
    """Определяет строгие параметры торгового поручения с проверкой лота и лимита цены."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    strategy_id: StrictIdentifier
    version: StrictPositiveInt
    broker_account_id: ResourceIdentifier
    instrument: StrictIdentifier
    quantity: StrictPositiveInt
    side: Literal["buy", "sell"] = "buy"
    order_type: Literal["limit", "market"] = "limit"
    lot_size: StrictPositiveInt
    limit_price: PositiveMoneyDecimal
    cost: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    quoted_at: AwareDateTime
    quote_expires_at: AwareDateTime
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    prepared_at: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None

    @model_validator(mode="after")
    def _validate_order_invariants(self) -> "CreateOrderInput":
        """Проверяет кратность лоту, стоимость поручения и валидность интервала котировки."""
        if self.quantity % self.lot_size != 0:
            raise ValueError("Количество бумаг должно быть кратно размеру лота.")
        expected_cost = (self.limit_price * self.quantity).quantize(Decimal("0.01"))
        if expected_cost != self.cost:
            raise ValueError("Стоимость поручения должна совпадать с произведением цены и количества.")
        if self.quote_expires_at <= self.quoted_at:
            raise ValueError("Срок действия котировки должен быть позже времени котировки.")
        return self


class OrderOutcomeOutput(StrictToolModel):
    """Возвращает подтверждённое состояние торгового поручения."""

    order_id: StrictIdentifier
    status: OperationLifecycleState
    filled_quantity: StrictNonNegativeInt
    executed_amount: NonNegativeMoneyDecimal
    currency: CurrencyCode = "RUB"
    order_status: Literal["open", "partially_filled", "filled", "cancelled", "rejected"] | None = None
    remaining_quantity: StrictNonNegativeInt | None = None
    reserved_amount: NonNegativeMoneyDecimal | None = None
    reason: PlainText | None = None


class CancelOrderInput(StrictToolModel):
    """Определяет параметры отмены остатка активного торгового поручения."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    order_id: ResourceIdentifier
    expected_status: Literal["open", "partially_filled"]
    filled_quantity: StrictNonNegativeInt
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None


class ReconcileOrderInput(StrictToolModel):
    """Запрашивает подтверждённое состояние торгового поручения."""

    client_id: StrictIdentifier
    order_id: ResourceIdentifier
    reject_expired_unplaced: bool = False
    draft_hash: StrictIdentifier | None = None
    connection_id: StrictIdentifier | None = None


class ReconcileOrderOutput(StrictToolModel):
    """Возвращает результат сверки торгового поручения."""

    found: bool
    order_id: StrictIdentifier
    status: OperationLifecycleState | None = None
    filled_quantity: StrictNonNegativeInt | None = None
    executed_amount: NonNegativeMoneyDecimal | None = None
    currency: CurrencyCode = "RUB"
    order_status: Literal["open", "partially_filled", "filled", "cancelled", "rejected"] | None = None
    remaining_quantity: StrictNonNegativeInt | None = None
    reserved_amount: NonNegativeMoneyDecimal | None = None
    reason: PlainText | None = None


class ReconcileInvestOperationInput(StrictToolModel):
    """Запрашивает сверку инвестиционной операции с поддержкой режима только чтения квитанции."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    action: Literal[
        "open_deposit",
        "close_deposit",
        "open_savings",
        "close_savings",
        "open_broker_account",
        "close_broker_account",
        "subscribe_catalog_strategy",
        "unsubscribe_catalog_strategy",
    ]
    nonce: StrictIdentifier | None = None
    sent_at: AwareDateTime | None = None
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    product_id: ResourceIdentifier | None = None
    broker_account_id: ResourceIdentifier | None = None
    from_bank_account_id: ResourceIdentifier | None = None
    to_bank_account_id: ResourceIdentifier | None = None
    initial_amount: PositiveMoneyDecimal | None = None
    expected_rate: NonNegativeRateDecimal | None = None
    expected_returned_amount: NonNegativeMoneyDecimal | None = None
    term_months: int | None = Field(default=None, ge=1, le=600)
    strategy_id: StrictIdentifier | None = None
    previous_strategy_id: StrictIdentifier | None = None
    expected_strategy_terms: dict[str, Any] | None = None
    operation_status: Literal["sending", "uncertain"] = "uncertain"
    read_only_receipt: bool = False
    connection_id: StrictIdentifier | None = None


class ReconcileInvestOperationOutput(StrictToolModel):
    """Возвращает результат сверки или пассивного чтения квитанции инвестиционной операции."""

    found: bool
    operation_id: StrictIdentifier
    status: OperationLifecycleState
    receipt_id: StrictIdentifier | None = None
    product_id: StrictIdentifier | None = None
    deposit_id: StrictIdentifier | None = None
    savings_id: StrictIdentifier | None = None
    broker_id: StrictIdentifier | None = None
    from_bank_account_id: StrictIdentifier | None = None
    to_bank_account_id: StrictIdentifier | None = None
    amount: NonNegativeMoneyDecimal | None = None
    rate: NonNegativeRateDecimal | None = None
    term_months: StrictPositiveInt | None = None
    returned_amount: NonNegativeMoneyDecimal | None = None
    expected_returned_amount: NonNegativeMoneyDecimal | None = None
    strategy_id: StrictIdentifier | None = None
    previous_strategy_id: StrictIdentifier | None = None
    strategy_terms: dict[str, Any] | None = None
    account_number: str | None = None
    reason_code: PlainText | None = None
    rejected_reason_code: PlainText | None = None
    read_only_used: bool = False


# ---------------------------------------------------------------------------
# Модели домена DIGITAL (13 операций)
# ---------------------------------------------------------------------------


class DigitalWalletItem(StrictToolModel):
    """Описывает цифровой кошелёк клиента с маскированным номером."""

    id: StrictIdentifier
    client_id: StrictIdentifier
    wallet_number: str = Field(min_length=4, max_length=64)
    balance: NonNegativeMoneyDecimal
    frozen_balance: NonNegativeMoneyDecimal
    currency: CurrencyCode = "RUB"
    status: PlainText
    opened_at: str | None = None


class DigitalTransactionItem(StrictToolModel):
    """Описывает транзакцию цифрового рубля."""

    id: StrictIdentifier
    sender_wallet_id: StrictIdentifier | None = None
    receiver_wallet_id: StrictIdentifier
    amount: NonNegativeMoneyDecimal
    status: PlainText
    smart_contract_id: StrictIdentifier | None = None
    timestamp: str | None = None
    operation_type: str | None = None


class DigitalContractEventItem(StrictToolModel):
    """Описывает событие оракула смарт-контракта."""

    id: StrictIdentifier | None = None
    event_type: str = ""
    status: str = ""
    oracle_name: str = ""
    reason: str | None = None
    occurred_at: str | None = None


class DigitalContractItem(StrictToolModel):
    """Описывает карточку смарт-контракта цифрового рубля."""

    id: StrictIdentifier
    creator_wallet_id: StrictIdentifier
    receiver_wallet_id: StrictIdentifier
    amount: NonNegativeMoneyDecimal
    condition_type: str = ""
    contract_hash: str | None = None
    template_id: str | None = None
    template_version: str | None = None
    timezone: str | None = None
    scheduled_at: str | None = None
    expires_at: str | None = None
    cancelled_at: str | None = None
    allow_cancel: bool = True
    condition_status: str = "pending"
    status: str = "active"
    created_at: str | None = None
    executed_at: str | None = None
    contract_spec: dict[str, Any] | None = None
    error_message: str | None = None
    events: tuple[DigitalContractEventItem, ...] = ()


class GetDigitalCapabilitiesInput(StrictToolModel):
    """Запрашивает поддерживаемые возможности адаптера цифрового рубля."""

    client_id: StrictIdentifier
    connection_id: StrictIdentifier | None = None


class GetDigitalCapabilitiesOutput(StrictToolModel):
    """Возвращает карту возможностей подключения цифрового рубля."""

    capabilities: dict[str, bool]
    max_contract_events: StrictNonNegativeInt
    allowed_on_execute: tuple[str, ...]
    allowed_on_expire: tuple[str, ...]
    allowed_trusted_oracles: tuple[str, ...]
    read_only: bool
    actions: tuple[str, ...]
    environment: str | None = None
    connection_id: str | None = None
    provider_id: str | None = None


class GetDigitalWalletInput(StrictToolModel):
    """Запрашивает цифровой кошелёк текущего владельца."""

    client_id: StrictIdentifier
    connection_id: StrictIdentifier | None = None


class GetDigitalWalletOutput(StrictToolModel):
    """Возвращает нормализованный кошелёк цифрового рубля."""

    wallet: DigitalWalletItem


class GetDigitalTransactionsInput(StrictToolModel):
    """Запрашивает историю операций цифрового кошелька."""

    client_id: StrictIdentifier
    wallet_id: ResourceIdentifier
    connection_id: StrictIdentifier | None = None


class GetDigitalTransactionsOutput(StrictToolModel):
    """Возвращает историю операций цифрового кошелька."""

    wallet_id: StrictIdentifier
    transactions: tuple[DigitalTransactionItem, ...]


class GetDigitalFundingAccountsInput(StrictToolModel):
    """Запрашивает банковские счета для пополнения и вывода цифрового рубля."""

    client_id: StrictIdentifier
    connection_id: StrictIdentifier | None = None


class LookupWalletInput(StrictToolModel):
    """Ищет реквизиты кошелька получателя по идентификатору или номеру."""

    client_id: StrictIdentifier
    receiver_identifier: SensitiveText
    connection_id: StrictIdentifier | None = None


class LookupWalletOutput(StrictToolModel):
    """Возвращает найденные публичные реквизиты кошелька получателя без баланса."""

    id: StrictIdentifier
    client_id: StrictIdentifier | None = None
    wallet_number: str = Field(min_length=4, max_length=64)
    status: PlainText


class GetSmartContractsInput(StrictToolModel):
    """Запрашивает смарт-контракты указанного кошелька."""

    client_id: StrictIdentifier
    wallet_id: ResourceIdentifier
    connection_id: StrictIdentifier | None = None


class GetSmartContractsOutput(StrictToolModel):
    """Возвращает список смарт-контрактов кошелька."""

    wallet_id: StrictIdentifier
    contracts: tuple[DigitalContractItem, ...]


class ContractStatusInput(StrictToolModel):
    """Запрашивает детальное состояние смарт-контракта."""

    client_id: StrictIdentifier
    contract_id: ResourceIdentifier
    connection_id: StrictIdentifier | None = None


class ContractStatusOutput(StrictToolModel):
    """Возвращает карточку смарт-контракта."""

    contract: DigitalContractItem


class ReconcileContractInput(StrictToolModel):
    """Запрашивает сверку смарт-контракта и подписанного итога расчёта."""

    client_id: StrictIdentifier
    contract_id: ResourceIdentifier
    creator_wallet_id: ResourceIdentifier | None = None
    receiver_wallet_id: ResourceIdentifier | None = None
    amount: PositiveMoneyDecimal | None = None
    contract_hash: StrictIdentifier | None = None
    expected_status: Literal["executed", "expired", "cancelled", "failed"] | None = None
    require_local_hash: bool = True
    connection_id: StrictIdentifier | None = None


class ReconcileContractOutput(StrictToolModel):
    """Возвращает сверенное состояние смарт-контракта и подтверждённый расчёт."""

    contract: DigitalContractItem
    settlement_verified: bool
    contract_status: PlainText | None = None
    contract_hash: StrictIdentifier | None = None
    paid_amount: NonNegativeMoneyDecimal | None = None
    refunded_amount: NonNegativeMoneyDecimal | None = None
    settlement_receipt_id: StrictIdentifier | None = None


class DigitalFundWithdrawInput(StrictToolModel):
    """Определяет параметры пополнения или вывода цифрового рубля."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    wallet_id: ResourceIdentifier
    bank_account_id: ResourceIdentifier
    amount: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    nonce: StrictIdentifier | None = None
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    sent_at: AwareDateTime | None = None
    is_retry: bool = False
    connection_id: StrictIdentifier | None = None


class DigitalFundWithdrawOutput(StrictToolModel):
    """Возвращает подтверждённый результат пополнения или вывода цифрового рубля."""

    wallet_id: StrictIdentifier
    bank_account_id: StrictIdentifier
    amount: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    receipt_id: StrictIdentifier | None = None
    status: OperationLifecycleState = OperationLifecycleState.COMPLETED


class DigitalTransferInput(StrictToolModel):
    """Определяет параметры перевода цифровых рублей между кошельками."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    wallet_id: ResourceIdentifier
    to_wallet_id: ResourceIdentifier
    amount: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    nonce: StrictIdentifier | None = None
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    sent_at: AwareDateTime | None = None
    is_retry: bool = False
    connection_id: StrictIdentifier | None = None

    @model_validator(mode="after")
    def _validate_wallets_distinct(self) -> "DigitalTransferInput":
        """Запрещает перевод цифрового рубля на собственный кошелёк."""
        if self.wallet_id == self.to_wallet_id:
            raise ValueError("Перевод на собственный цифровой кошелёк запрещён.")
        return self


class DigitalTransferOutput(StrictToolModel):
    """Возвращает подтверждённый результат перевода цифровых рублей."""

    transaction_id: StrictIdentifier
    sender_wallet_id: StrictIdentifier
    receiver_wallet_id: StrictIdentifier
    amount: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    receipt_id: StrictIdentifier | None = None
    status: OperationLifecycleState = OperationLifecycleState.COMPLETED


class CreateSmartContractInput(StrictToolModel):
    """Определяет строгую декларативную схему создания смарт-контракта цифрового рубля."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    wallet_id: ResourceIdentifier
    receiver_wallet_id: ResourceIdentifier
    amount: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    condition_type: StrictIdentifier
    contract_hash: StrictIdentifier
    template_id: StrictIdentifier
    template_version: StrictIdentifier
    timezone: PlainText
    scheduled_at: AwareDateTime | None = None
    expires_at: AwareDateTime | None = None
    allow_cancel: bool = True
    required_events: tuple[StrictIdentifier, ...] = ()
    trusted_oracles: tuple[StrictIdentifier, ...] = ()
    event_oracles: dict[StrictIdentifier, tuple[StrictIdentifier, ...]] = Field(default_factory=dict)
    on_execute: Literal["transfer_to_receiver"] = "transfer_to_receiver"
    on_expire: Literal["refund_to_creator"] = "refund_to_creator"
    allowed_events: tuple[StrictIdentifier, ...] = ()
    contract_code: str | None = Field(default=None, min_length=1, max_length=32768)
    contract_spec: dict[str, Any] | None = None
    nonce: StrictIdentifier | None = None
    thread_id: StrictIdentifier | None = None
    confirmation_expires_at: AwareDateTime | None = None
    sent_at: AwareDateTime | None = None
    is_retry: bool = False
    connection_id: StrictIdentifier | None = None

    @model_validator(mode="after")
    def _validate_contract_parties(self) -> "CreateSmartContractInput":
        """Проверяет различие сторон контракта и корректность временных границ."""
        if self.wallet_id == self.receiver_wallet_id:
            raise ValueError("Создатель и получатель смарт-контракта должны различаться.")
        if self.scheduled_at is not None and self.expires_at is not None and self.expires_at <= self.scheduled_at:
            raise ValueError("Срок истечения смарт-контракта должен быть позже планового времени исполнения.")
        return self


class CreateSmartContractOutput(StrictToolModel):
    """Возвращает подтверждённый результат активации смарт-контракта."""

    contract_id: StrictIdentifier
    creator_wallet_id: StrictIdentifier
    receiver_wallet_id: StrictIdentifier
    amount: PositiveMoneyDecimal
    contract_hash: StrictIdentifier
    contract_status: OperationLifecycleState
    receipt_id: StrictIdentifier | None = None


class CancelSmartContractInput(StrictToolModel):
    """Определяет параметры отмены активного смарт-контракта."""

    client_id: StrictIdentifier
    operation_id: StrictIdentifier
    contract_id: ResourceIdentifier
    wallet_id: ResourceIdentifier
    receiver_wallet_id: ResourceIdentifier
    amount: PositiveMoneyDecimal
    currency: CurrencyCode = "RUB"
    contract_hash: StrictIdentifier | None = None
    reason: PlainText | None = None
    nonce: StrictIdentifier | None = None
    thread_id: StrictIdentifier | None = None
    expires_at: AwareDateTime | None = None
    sent_at: AwareDateTime | None = None
    is_retry: bool = False
    connection_id: StrictIdentifier | None = None


class CancelSmartContractOutput(StrictToolModel):
    """Возвращает подтверждённый результат отмены смарт-контракта и возврата резерва."""

    contract_id: StrictIdentifier
    status: OperationLifecycleState
    refunded_amount: NonNegativeMoneyDecimal
    receipt_id: StrictIdentifier | None = None


# ---------------------------------------------------------------------------
# Модели домена ANALYTICS (4 операции)
# ---------------------------------------------------------------------------


class AnalyticsSnapshotInput(StrictToolModel):
    """Запрашивает read-only аналитический снимок домена."""

    client_id: StrictIdentifier
    include_history: bool = False
    now_utc: AwareDateTime | None = None
    connection_id: StrictIdentifier | None = None


class AnalyticsBankAccountItem(StrictToolModel):
    """Описывает очищенный банковский счёт в аналитическом снимке."""

    id: StrictIdentifier
    client_id: StrictIdentifier
    account_number: str = Field(min_length=4, max_length=32)
    balance: NonNegativeMoneyDecimal
    currency: CurrencyCode
    status: PlainText


class AnalyticsBankTransactionItem(StrictToolModel):
    """Описывает обезличенную банковскую транзакцию для аналитических агрегатов."""

    id: StrictIdentifier
    account_id: StrictIdentifier
    client_id: StrictIdentifier
    category: str
    operation_type: str
    amount: NonNegativeMoneyDecimal
    commission: NonNegativeMoneyDecimal
    status: PlainText
    date: str | None = None
    time: str | None = None
    idempotency_key: str | None = None
    counterparty_account_id: str | None = None
    counterparty_scope: Literal["own", "external", "unknown"] = "unknown"


class AnalyticsBankSnapshotOutput(StrictToolModel):
    """Возвращает read-only банковский снимок и границы покрытия истории."""

    domain: Literal["bank"] = "bank"
    connection_id: StrictIdentifier
    provider_id: str | None = None
    environment: str | None = None
    accounts: tuple[AnalyticsBankAccountItem, ...]
    transactions: tuple[AnalyticsBankTransactionItem, ...] = ()
    history_from: AwareDateTime | None = None
    history_to: AwareDateTime | None = None
    gaps: tuple[str, ...] = ()


class AnalyticsInvestProductItem(StrictToolModel):
    """Описывает обезличенный инвестиционный продукт в аналитическом снимке."""

    id: StrictIdentifier
    client_id: StrictIdentifier
    status: PlainText
    account_number: str = Field(min_length=4, max_length=64)
    balance: NonNegativeMoneyDecimal
    currency: CurrencyCode = "RUB"
    term_months: StrictPositiveInt | None = None
    interest_rate: NonNegativeRateDecimal | None = None
    strategy_id: StrictIdentifier | None = None
    opened_at: str | None = None
    closed_at: str | None = None
    initial_amount: NonNegativeMoneyDecimal | None = None
    returned_amount: NonNegativeMoneyDecimal | None = None
    monthly_income: SignedMoneyDecimal | None = None
    idempotency_key: str | None = None
    close_idempotency_key: str | None = None
    payout_key: str | None = None
    source_bank_account_id: StrictIdentifier | None = None
    payout_account_id: StrictIdentifier | None = None


class AnalyticsInvestPositionItem(StrictToolModel):
    """Описывает рыночную позицию в аналитическом инвестиционном снимке."""

    instrument: StrictIdentifier
    currency: CurrencyCode
    valuation: NonNegativeMoneyDecimal
    quantity: PlainText | StrictNonNegativeInt | NonNegativeRateDecimal | None = None
    as_of: str | None = None


class AnalyticsLocalStrategyItem(StrictToolModel):
    """Описывает локальную инвестиционную стратегию в аналитическом снимке."""

    strategy_id: str
    version: StrictNonNegativeInt = 0
    status: str
    instrument: str = ""
    budget: NonNegativeMoneyDecimal = Decimal("0.00")


class AnalyticsLocalOrderItem(StrictToolModel):
    """Описывает локальное торговое поручение в аналитическом снимке."""

    order_id: str
    strategy_id: str = ""
    status: str
    reserved_amount: NonNegativeMoneyDecimal = Decimal("0.00")
    executed_amount: NonNegativeMoneyDecimal = Decimal("0.00")
    filled_quantity: StrictNonNegativeInt = 0


class AnalyticsInvestSnapshotOutput(StrictToolModel):
    """Возвращает read-only инвестиционный снимок."""

    domain: Literal["invest"] = "invest"
    connection_id: StrictIdentifier
    provider_id: str | None = None
    environment: str | None = None
    deposits: tuple[AnalyticsInvestProductItem, ...]
    savings_accounts: tuple[AnalyticsInvestProductItem, ...]
    broker_accounts: tuple[AnalyticsInvestProductItem, ...]
    positions: tuple[AnalyticsInvestPositionItem, ...] = ()
    strategies: tuple[AnalyticsLocalStrategyItem, ...] = ()
    orders: tuple[AnalyticsLocalOrderItem, ...] = ()
    local_state_available: bool = True
    history_from: AwareDateTime | None = None
    history_to: AwareDateTime | None = None
    gaps: tuple[str, ...] = ()


class AnalyticsVerifiedSettlementItem(StrictToolModel):
    """Описывает подтверждённый расчёт смарт-контракта в аналитике."""

    contract_status: PlainText
    paid_amount: NonNegativeMoneyDecimal
    refunded_amount: NonNegativeMoneyDecimal


class AnalyticsDigitalContractItem(StrictToolModel):
    """Описывает обезличенный смарт-контракт в аналитическом снимке."""

    id: StrictIdentifier
    creator_wallet_id: StrictIdentifier
    receiver_wallet_id: StrictIdentifier
    amount: NonNegativeMoneyDecimal
    contract_hash: str | None = None
    status: PlainText
    executed_at: str | None = None
    verified_settlement: AnalyticsVerifiedSettlementItem | None = None


class AnalyticsDigitalTransactionItem(StrictToolModel):
    """Описывает обезличенную транзакцию цифрового рубля для аналитики."""

    id: StrictIdentifier
    sender_wallet_id: StrictIdentifier | None = None
    receiver_wallet_id: StrictIdentifier
    amount: NonNegativeMoneyDecimal
    status: PlainText
    smart_contract_id: StrictIdentifier | None = None
    timestamp: str | None = None
    operation_type: str | None = None
    client_id: StrictIdentifier | None = None
    idempotency_key: str | None = None
    bank_account_id: StrictIdentifier | None = None


class AnalyticsDigitalSnapshotOutput(StrictToolModel):
    """Возвращает read-only снимок цифрового рубля."""

    domain: Literal["digital"] = "digital"
    connection_id: StrictIdentifier
    provider_id: str | None = None
    environment: str | None = None
    wallet: DigitalWalletItem | None = None
    smart_contracts: tuple[AnalyticsDigitalContractItem, ...] = ()
    transactions: tuple[AnalyticsDigitalTransactionItem, ...] = ()
    smart_contracts_available: bool = True
    transactions_available: bool = True
    history_from: AwareDateTime | None = None
    history_to: AwareDateTime | None = None
    gaps: tuple[str, ...] = ()


class StoredSnapshotsInput(StrictToolModel):
    """Запрашивает ранее сохранённые зашифрованные снимки аналитики владельца."""

    client_id: StrictIdentifier
    source: Literal["bank", "invest", "digital"] | None = None
    source_connection_id: StrictIdentifier | None = None
    latest_only: bool = True
    connection_id: StrictIdentifier | None = None


class StoredSnapshotItem(StrictToolModel):
    """Описывает один сохранённый снимок аналитики без секретов и сырых квитанций."""

    id: StrictPositiveInt
    client_id: StrictIdentifier
    source: Literal["bank", "invest", "digital"]
    connection_id: StrictIdentifier
    captured_at: AwareDateTime
    history_from: AwareDateTime | None = None
    history_to: AwareDateTime | None = None
    payload: dict[str, Any]


class StoredSnapshotsOutput(StrictToolModel):
    """Возвращает сохранённые аналитические снимки указанного владельца."""

    snapshots: tuple[StoredSnapshotItem, ...]


__all__ = [
    "AnalyticsBankAccountItem",
    "AnalyticsBankSnapshotOutput",
    "AnalyticsBankTransactionItem",
    "AnalyticsDigitalContractItem",
    "AnalyticsDigitalSnapshotOutput",
    "AnalyticsDigitalTransactionItem",
    "AnalyticsInvestPositionItem",
    "AnalyticsInvestProductItem",
    "AnalyticsInvestSnapshotOutput",
    "AnalyticsLocalOrderItem",
    "AnalyticsLocalStrategyItem",
    "AnalyticsSnapshotInput",
    "AnalyticsVerifiedSettlementItem",
    "AwareDateTime",
    "BankAccountItem",
    "BankAutoPaymentItem",
    "BankCardItem",
    "BankCardResultOutput",
    "BankTariffItem",
    "BankTransactionItem",
    "BankTransferInput",
    "BankTransferOutput",
    "CancelOrderInput",
    "CancelSmartContractInput",
    "CancelSmartContractOutput",
    "CardActionInput",
    "CardActionOutput",
    "CloseAccountInput",
    "CloseAccountOutput",
    "CloseBrokerAccountInput",
    "CloseBrokerAccountOutput",
    "CloseDepositInput",
    "CloseDepositOutput",
    "CloseSavingsInput",
    "CloseSavingsOutput",
    "ContractStatusInput",
    "ContractStatusOutput",
    "CreateAutopaymentInput",
    "CreateAutopaymentOutput",
    "CreateOrderInput",
    "CreateSmartContractInput",
    "CreateSmartContractOutput",
    "CurrencyCode",
    "DataDisclosurePolicy",
    "DesignStrategyInput",
    "DesignStrategyOutput",
    "DigitalContractEventItem",
    "DigitalContractItem",
    "DigitalFundWithdrawInput",
    "DigitalFundWithdrawOutput",
    "DigitalTransactionItem",
    "DigitalTransferInput",
    "DigitalTransferOutput",
    "DigitalWalletItem",
    "FundingAccountItem",
    "GetBankAccountsInput",
    "GetBankAccountsOutput",
    "GetBankAutopaymentsInput",
    "GetBankAutopaymentsOutput",
    "GetBankCapabilitiesInput",
    "GetBankCapabilitiesOutput",
    "GetBankCardsInput",
    "GetBankCardsOutput",
    "GetBankStatementInput",
    "GetBankStatementOutput",
    "GetBankTariffInput",
    "GetBankTariffOutput",
    "GetDigitalCapabilitiesInput",
    "GetDigitalCapabilitiesOutput",
    "GetDigitalFundingAccountsInput",
    "GetDigitalTransactionsInput",
    "GetDigitalTransactionsOutput",
    "GetDigitalWalletInput",
    "GetDigitalWalletOutput",
    "GetFundingAccountsOutput",
    "GetInvestCapabilitiesInput",
    "GetInvestCapabilitiesOutput",
    "GetInvestFundingAccountsInput",
    "GetInvestPortfolioInput",
    "GetInvestPortfolioOutput",
    "GetInvestStrategiesInput",
    "GetInvestStrategiesOutput",
    "GetProductTermsInput",
    "GetProductTermsOutput",
    "GetQuoteInput",
    "GetQuoteOutput",
    "GetSmartContractsInput",
    "GetSmartContractsOutput",
    "InvestCatalogStrategyItem",
    "InvestPositionItem",
    "InvestProductItem",
    "IssueCardInput",
    "LookupWalletInput",
    "LookupWalletOutput",
    "NonNegativeMoneyDecimal",
    "NonNegativeRateDecimal",
    "OpenBrokerAccountInput",
    "OpenBrokerAccountOutput",
    "OpenDepositInput",
    "OpenDepositOutput",
    "OpenSavingsInput",
    "OpenSavingsOutput",
    "OperationKind",
    "OperationLifecycleState",
    "OrderOutcomeOutput",
    "PauseStrategyInput",
    "PauseStrategyOutput",
    "PlainText",
    "PositiveMoneyDecimal",
    "ReconcileContractInput",
    "ReconcileContractOutput",
    "ReconcileInvestOperationInput",
    "ReconcileInvestOperationOutput",
    "ReconcileOrderInput",
    "ReconcileOrderOutput",
    "ReissueCardInput",
    "ResourceIdentifier",
    "RetryPolicy",
    "SensitiveText",
    "SignedMoneyDecimal",
    "StoredSnapshotItem",
    "StoredSnapshotsInput",
    "StoredSnapshotsOutput",
    "StrictIdentifier",
    "StrictNonNegativeInt",
    "StrictPositiveInt",
    "StrictToolModel",
    "SubscribeCatalogStrategyInput",
    "SubscribeCatalogStrategyOutput",
    "ToolDomain",
    "ToolExecutionConstraints",
    "ToolSpec",
    "UnsubscribeCatalogStrategyInput",
    "UnsubscribeCatalogStrategyOutput",
    "normalize_lifecycle_state",
]
