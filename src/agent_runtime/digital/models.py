"""Определяет доменные модели, контракты, исключения и схемы намерений цифрового рубля."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
import hashlib
import json
import re
from typing import Any, Literal, Protocol, TypedDict, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..shared.models import validate_money

DigitalStatus = Literal[
    "model_error",
    "digital_read",
    "digital_clarify",
    "digital_error",
    "digital_rejected",
    "awaiting_confirmation",
    "operation_completed",
    "operation_rejected",
    "operation_uncertain",
    "operation_cancelled",
]

DigitalAction = Literal[
    "capabilities",
    "get_wallet",
    "get_transactions",
    "get_funding_accounts",
    "lookup_wallet",
    "get_smart_contracts",
    "contract_status",
    "reconcile_contract",
    "fund",
    "withdraw",
    "transfer",
    "create_smart_contract",
    "cancel_smart_contract",
    "clarify",
]

DigitalOperationState = Literal["draft", "sending", "uncertain", "completed", "rejected", "cancelled"]
DigitalContractState = Literal["reserved", "awaiting_events", "executed", "expired", "cancelled", "failed"]
CatalogSearchOutcome = Literal["exact_match", "partial_match", "no_match", "catalog_error"]

ALLOWED_ON_EXECUTE: tuple[str, ...] = ("transfer_to_receiver",)
ALLOWED_ON_EXPIRE: tuple[str, ...] = ("refund_to_creator",)
ALLOWED_TRUSTED_ORACLES: tuple[str, ...] = (
    "platform_scheduler",
    "delivery_oracle",
    "logistics_tracker",
    "service_oracle",
    "acceptance_oracle",
    "buyer_oracle",
    "default_oracle",
)

ALLOWED_CONTRACT_CAPABILITIES: dict[str, Any] = {
    "max_events": 8,
    "supports_schedule": True,
    "supports_expiry": True,
    "allowed_on_execute": list(ALLOWED_ON_EXECUTE),
    "allowed_on_expire": list(ALLOWED_ON_EXPIRE),
    "allowed_trusted_oracles": list(ALLOWED_TRUSTED_ORACLES),
    "allow_cancel_values": [True, False],
    "supports_partial_transfers": False,
    "supports_external_calls": False,
    "supports_loops_or_arbitrary_code": False,
}

MUTATING_ACTIONS = frozenset(
    {
        "fund",
        "withdraw",
        "transfer",
        "create_smart_contract",
        "cancel_smart_contract",
    }
)

_TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_CODE_INJECTION_FRAGMENTS = (
    "def ",
    "import ",
    "from ",
    "__",
    "exec(",
    "eval(",
    "compile(",
    "open(",
    "lambda",
    ";",
    "\n",
    "\r",
)


def validate_contract_token(value: str, *, field_name: str) -> str:
    """Проверяет имя события, оракула или типа условия на отсутствие инъекций и кода.

    Аргументы:
        value: Проверяемая строка токена.
        field_name: Имя поля для диагностического сообщения.

    Возвращает:
        Очищенную строку токена.

    Вызывает:
        ValueError: Токен пустой, содержит опасные фрагменты или нарушает алфавит идентификатора.
    """
    if not isinstance(value, str):
        raise ValueError(f"Поле {field_name} должно быть строкой.")
    cleaned = value.strip()
    lowered = cleaned.lower()
    if any(fragment in lowered for fragment in _CODE_INJECTION_FRAGMENTS):
        raise ValueError(f"Поле {field_name} содержит недопустимые конструкции.")
    if _TOKEN_PATTERN.fullmatch(cleaned) is None:
        raise ValueError(f"Поле {field_name} должно содержать только буквы, цифры и символы _ . -.")
    return cleaned


_MASKED_WALLET_PATTERN = re.compile(r"\d{4}\*{4,11}\d{4}")
_WALLET_SEPARATOR_CHARACTERS = r"\s\-\u00ad\u2010-\u2015\u2212\ufe63\uff0d"
_WALLET_SEPARATOR_PATTERN = re.compile(rf"[{_WALLET_SEPARATOR_CHARACTERS}]")
_MASKED_WALLET_IN_TEXT_PATTERN = re.compile(
    rf"\d{{4}}[{_WALLET_SEPARATOR_CHARACTERS}]*\*{{4,11}}[{_WALLET_SEPARATOR_CHARACTERS}]*\d{{4}}"
)
_DIGIT_RUN_PATTERN = re.compile(rf"\d+(?:[{_WALLET_SEPARATOR_CHARACTERS}]+\d+)*")
_DIGIT_GROUP_PATTERN = re.compile(r"\d+")


def mask_wallet_number(wallet_number: object) -> str:
    """Маскирует номер кошелька из 13–19 цифр, оставляя не более первых и последних четырёх цифр.

    Аргументы:
        wallet_number: Исходный номер кошелька, уже маскированная строка или произвольное значение.

    Возвращает:
        Маскированный номер вида ``5987********8765`` или ``****`` для коротких и неподходящих значений.
    """
    if wallet_number is None:
        return "****"
    cleaned = _WALLET_SEPARATOR_PATTERN.sub("", str(wallet_number))
    if cleaned.isascii() and _MASKED_WALLET_PATTERN.fullmatch(cleaned) is not None:
        return f"{cleaned[:4]}********{cleaned[-4:]}"
    if cleaned.isascii() and cleaned.isdigit() and 13 <= len(cleaned) <= 19:
        return f"{cleaned[:4]}********{cleaned[-4:]}"
    return "****"


def normalize_wallet_identifier(identifier: str) -> str:
    """Сводит 13–19-значный номер кошелька с разделителями к компактной цифровой строке.

    Аргументы:
        identifier: Строковый идентификатор или номер кошелька получателя.

    Возвращает:
        Компактную строку цифр при 13–19 ASCII-цифрах либо очищенный исходный идентификатор.
    """
    cleaned = identifier.strip()
    compact = _WALLET_SEPARATOR_PATTERN.sub("", cleaned)
    if compact.isascii() and compact.isdigit() and 13 <= len(compact) <= 19:
        return compact
    return cleaned


def sanitize_wallet_text(text: str | None, *, raw_wallet: str | None = None) -> str | None:
    """Маскирует номера кошельков и карт (13–19 цифр), если они встретились в тексте.

    Аргументы:
        text: Исходный текст или ``None``.
        raw_wallet: Явный номер кошелька, который также требуется заменить на маску.

    Возвращает:
        Текст с замаскированными номерами кошельков либо ``None``.
    """
    if text is None:
        return None
    sanitized = text
    if raw_wallet and sum(ch.isdigit() for ch in raw_wallet) >= 12:
        sanitized = sanitized.replace(raw_wallet, mask_wallet_number(raw_wallet))
    return mask_wallet_references(sanitized)[0]


def mask_wallet_references(text: str) -> tuple[str, dict[str, str | None]]:
    """Скрывает 13–19-значные номера кошельков и возвращает соответствия однозначных масок.

    Аргументы:
        text: Исходный текст сообщения или описания.

    Возвращает:
        Кортеж ``(маскированный_текст, словарь_соответствий)``, где неоднозначные маски
        помечены значением ``None``.
    """
    parts: list[str] = []
    references: dict[str, str | None] = {}
    cursor = 0
    for run in _DIGIT_RUN_PATTERN.finditer(text):
        for begin, end, unambiguous in _wallet_spans(run.group()):
            start, stop = run.start() + begin, run.start() + end
            digits = "".join(character for character in text[start:stop] if character.isdecimal())
            mask = mask_wallet_number(digits) if unambiguous and digits.isascii() else "****"
            if unambiguous and digits.isascii() and mask != "****":
                previous = references.setdefault(mask, digits)
                if previous != digits:
                    references[mask] = None
            parts.extend((text[cursor:start], mask))
            cursor = stop
    for existing in _MASKED_WALLET_IN_TEXT_PATTERN.finditer(text):
        mask = mask_wallet_number(existing.group())
        if mask in references:
            references[mask] = None
    parts.append(text[cursor:])
    return "".join(parts), references


def _wallet_spans(run: str) -> list[tuple[int, int, bool]]:
    """Объединяет пересечения кандидатов 13–19 цифр и помечает неоднозначные области."""
    groups = list(_DIGIT_GROUP_PATTERN.finditer(run))
    spans: list[tuple[int, int, bool]] = []
    for start, first in enumerate(groups):
        first_size = len(first.group())
        if 13 <= first_size <= 19:
            _add_wallet_span(spans, first.start(), first.end())
        if not 4 <= first_size <= 6:
            continue
        total = first_size
        for offset, group in enumerate(groups[start + 1 : start + 6], 1):
            size = len(group.group())
            total += size
            if total > 19:
                break
            if total >= 13 and (size <= 7 or (offset == 1 and size <= 15)):
                _add_wallet_span(spans, first.start(), group.end())
            if not 3 <= size <= 8:
                break
    if not spans and len(groups) > 1 and 13 <= sum(len(group.group()) for group in groups) <= 19:
        return [(0, len(run), False)]
    return spans


def _add_wallet_span(spans: list[tuple[int, int, bool]], start: int, stop: int) -> None:
    """Добавляет непересекающийся фрагмент либо скрывает объединённую неоднозначную область."""
    if spans and start < spans[-1][1]:
        previous_start, previous_stop, _ = spans[-1]
        spans[-1] = (previous_start, max(previous_stop, stop), False)
    else:
        spans.append((start, stop, True))


class DigitalResult(TypedDict):
    """Возвращает сериализуемый итог цифрового подграфа для Supervisor."""

    status: DigitalStatus
    message: str
    digital_data: dict[str, Any] | None
    confirmation: dict[str, Any] | None
    thread_id: str


@dataclass(frozen=True, slots=True)
class DigitalAdapterCapabilities:
    """Описывает поддерживаемые возможности адаптера цифрового рубля."""

    supports_wallet: bool = True
    supports_fund: bool = True
    supports_withdraw: bool = True
    supports_transfer: bool = True
    supports_smart_contracts: bool = True
    supports_cancel_contract: bool = True
    supports_schedule: bool = True
    supports_events: bool = True
    max_contract_events: int = 8
    allowed_on_execute: tuple[str, ...] = ALLOWED_ON_EXECUTE
    allowed_on_expire: tuple[str, ...] = ALLOWED_ON_EXPIRE
    allowed_trusted_oracles: tuple[str, ...] = ALLOWED_TRUSTED_ORACLES


class StructuredDealConditions(BaseModel):
    """Хранит нормализованные структурированные условия сделки до поиска в каталоге."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    amount: str = Field(min_length=1, max_length=24)
    timezone: str = Field(min_length=1, max_length=64)
    scheduled_at: str | None = Field(default=None, max_length=64)
    expires_at: str | None = Field(default=None, max_length=64)
    required_events: list[str] = Field(default_factory=list, max_length=16)
    trusted_oracles: list[str] = Field(default_factory=list, max_length=16)
    event_oracles: dict[str, list[str]] = Field(default_factory=dict)
    on_execute: Literal["transfer_to_receiver"] = "transfer_to_receiver"
    on_expire: Literal["refund_to_creator"] = "refund_to_creator"
    allow_cancel: bool | None = None
    condition_type: str | None = Field(default=None, max_length=64)

    @field_validator("required_events", "trusted_oracles")
    @classmethod
    def _validate_token_list(cls, items: list[str]) -> list[str]:
        """Проверяет каждый идентификатор события или оракула."""
        return [validate_contract_token(item, field_name="token") for item in items]

    @field_validator("event_oracles")
    @classmethod
    def _validate_event_oracles(cls, mapping: dict[str, list[str]]) -> dict[str, list[str]]:
        """Проверяет ключи событий и списки доверенных оракулов."""
        cleaned: dict[str, list[str]] = {}
        for event_name, oracles in mapping.items():
            clean_event = validate_contract_token(event_name, field_name="event_oracles.key")
            cleaned[clean_event] = [validate_contract_token(o, field_name="event_oracles.value") for o in oracles]
        return cleaned

    @field_validator("condition_type")
    @classmethod
    def _validate_condition_type(cls, value: str | None) -> str | None:
        """Проверяет допустимый идентификатор типа условия."""
        if value is None:
            return None
        return validate_contract_token(value, field_name="condition_type")


class DeclarativeContractSpec(BaseModel):
    """Описывает строгую декларативную спецификацию контракта без произвольного кода."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    template_id: str = Field(min_length=1, max_length=64)
    template_version: str = Field(min_length=1, max_length=32)
    condition_type: str = Field(min_length=1, max_length=64)
    amount: Decimal
    timezone: str = Field(min_length=1, max_length=64)
    scheduled_at: datetime | None = None
    expires_at: datetime | None = None
    required_events: tuple[str, ...] = ()
    allowed_events: tuple[str, ...] = ()
    trusted_oracles: tuple[str, ...] = ()
    event_oracles: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    on_execute: Literal["transfer_to_receiver"] = "transfer_to_receiver"
    on_expire: Literal["refund_to_creator"] = "refund_to_creator"
    allow_cancel: bool = True
    source: Literal["catalog_template", "contract_author"]

    @field_validator("template_id", "condition_type")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        """Проверяет идентификатор шаблона и тип условия."""
        return validate_contract_token(value, field_name="spec_id")

    @field_validator("amount", mode="before")
    @classmethod
    def _validate_spec_amount(cls, value: object) -> Decimal:
        """Проверяет положительную сумму контракта в Decimal."""
        return validate_money(value, require_positive=True)

    @field_validator("required_events", "allowed_events", "trusted_oracles")
    @classmethod
    def _validate_tuples(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Проверяет отсутствие дубликатов и инъекций в списках событий и оракулов."""
        cleaned = tuple(validate_contract_token(item, field_name="spec_token") for item in values)
        if len(set(cleaned)) != len(cleaned):
            raise ValueError("Списки событий и оракулов не должны содержать дубликатов.")
        return cleaned

    @field_validator("event_oracles")
    @classmethod
    def _validate_oracle_map(cls, mapping: dict[str, tuple[str, ...]]) -> dict[str, tuple[str, ...]]:
        """Проверяет соответствие событий их доверенным источникам."""
        cleaned: dict[str, tuple[str, ...]] = {}
        for event_name, oracles in mapping.items():
            clean_ev = validate_contract_token(event_name, field_name="event_oracles.key")
            clean_oracles = tuple(validate_contract_token(o, field_name="event_oracles.value") for o in oracles)
            cleaned[clean_ev] = clean_oracles
        return cleaned


class DigitalIntent(BaseModel):
    """Проверяет недоверенное намерение модели без идентификатора владельца и кода."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    action: DigitalAction
    amount: str | None = Field(default=None, min_length=1, max_length=24)
    bank_account_id: str | None = Field(default=None, max_length=128)
    receiver_identifier: str | None = Field(default=None, max_length=128)
    contract_id: str | None = Field(default=None, max_length=128)
    operation_id: str | None = Field(default=None, max_length=128)
    reason: str | None = Field(default=None, max_length=300)
    condition_type: str | None = Field(default=None, max_length=64)
    timezone: str | None = Field(default=None, max_length=64)
    scheduled_at: str | None = Field(default=None, max_length=64)
    expires_at: str | None = Field(default=None, max_length=64)
    required_events: list[str] | None = Field(default=None, max_length=16)
    trusted_oracles: list[str] | None = Field(default=None, max_length=16)
    event_oracles: dict[str, list[str]] | None = None
    on_execute: Literal["transfer_to_receiver"] | None = None
    on_expire: Literal["refund_to_creator"] | None = None
    allow_cancel: bool | None = None
    accept_partial_adjustment: bool | None = None
    clarification_question: str | None = Field(default=None, max_length=512)


@runtime_checkable
class DigitalModel(Protocol):
    """Определяет интерфейс вызова модели для разбора намерения цифрового рубля."""

    def generate_structured(
        self,
        instruction: str,
        message: str,
        *,
        response_schema: dict[str, Any],
    ) -> str:
        """Возвращает одно JSON-намерение по переданной схеме."""


class DigitalReadError(Exception):
    """Обозначает сбой чтения или проверки ответа сервиса цифрового рубля."""


class DigitalRejectedError(Exception):
    """Обозначает явный программный или серверный отказ до исполнения операции."""


class DigitalProvenRejectionError(DigitalRejectedError):
    """Передаёт подписанную квитанцию об окончательном отказе межкнижной операции."""

    def __init__(self, evidence: dict[str, Any]) -> None:
        """Сохраняет проверенные реквизиты квитанции отказа."""
        super().__init__("Сервис цифрового рубля подтвердил окончательный отказ операции с возвратом средств.")
        self.evidence = evidence


class DigitalConfirmationError(ValueError):
    """Обозначает несовпадение реквизитов подтверждения с ожидающим черновиком."""


class DigitalUncertainError(Exception):
    """Обозначает неопределённый результат после отправки запроса."""


class DigitalCatalogError(Exception):
    """Обозначает ошибку доступа, чтения или формата локального каталога шаблонов."""


class DigitalValidationError(DigitalRejectedError):
    """Обозначает отказ валидации, компиляции или симуляции смарт-контракта."""


class DigitalAuthorError(Exception):
    """Обозначает сбой или недопустимый вызов автора смарт-контрактов."""


class DigitalClarification(Exception):
    """Хранит запрос на уточнение недостающих параметров или корректировки условий."""

    def __init__(self, message: str, data: dict[str, Any] | None = None) -> None:
        """Сохраняет текст уточнения и структурированные метаданные."""
        super().__init__(message)
        self.data = data


@dataclass(frozen=True, slots=True)
class DigitalOperation:
    """Хранит долговечные реквизиты согласия, подключения и отправки операции."""

    operation_id: str
    thread_id: str
    client_id: str
    action: str
    connection_id: str
    draft_hash: str
    prepared_at: datetime
    expires_at: datetime
    details: dict[str, Any]
    contract_hash: str | None = None
    status: DigitalOperationState = "draft"
    nonce: str | None = None
    sent_at: datetime | None = None
    result: dict[str, Any] | None = None


@runtime_checkable
class DigitalService(Protocol):
    """Разделяет цифровой подграф и HTTP-шлюз симуляции цифрового рубля."""

    connection_id: str
    capabilities: DigitalAdapterCapabilities

    def get_wallet(self, client_id: str) -> dict[str, Any]:
        """Возвращает нормализованный кошелёк указанного клиента."""

    def get_transactions(self, wallet_id: str) -> list[dict[str, Any]]:
        """Возвращает историю транзакций указанного кошелька."""

    def get_smart_contracts(self, wallet_id: str) -> list[dict[str, Any]]:
        """Возвращает список смарт-контрактов указанного кошелька."""

    def get_smart_contract(self, contract_id: str) -> dict[str, Any]:
        """Возвращает карточку смарт-контракта и подтверждённые события оракула."""

    def get_contract_settlement(
        self,
        contract: dict[str, Any],
        *,
        require_local_hash: bool = True,
    ) -> dict[str, Any] | None:
        """Сверяет итог расчёта по криптографической квитанции исходного подключения."""

    def get_funding_accounts(self, client_id: str) -> list[dict[str, Any]]:
        """Возвращает рублёвые счета финансирования клиента."""

    def lookup_wallet(self, identifier: str) -> dict[str, Any]:
        """Ищет публичные реквизиты кошелька получателя по идентификатору без баланса."""

    def execute(self, operation: DigitalOperation) -> dict[str, Any]:
        """Отправляет подтверждённую мутацию одним запросом с сохранёнными ключом и nonce."""

    def reconcile(self, operation: DigitalOperation) -> dict[str, Any] | None:
        """Сверяет исход отправленной операции по исходному подключению и ключу."""


def _json_default(value: object) -> str:
    """Сериализует конечные ``Decimal`` в строку и отклоняет неконечные значения."""
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("Неконечное значение Decimal не может быть сериализовано в JSON.")
        return str(value)
    raise TypeError(f"Объект типа {type(value).__name__} не поддерживается в canonical_json.")


def canonical_json(value: object) -> str:
    """Сериализует JSON-объект детерминированно для хэширования и хранения.

    Аргументы:
        value: JSON-совместимое значение.

    Возвращает:
        Каноническую строку JSON без пробелов с отсортированными ключами.
    """
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
        default=_json_default,
    )


def draft_digest(operation: DigitalOperation) -> str:
    """Вычисляет контрольный SHA-256 хэш черновика с привязкой к контракту и подключению.

    Аргументы:
        operation: Операция цифрового рубля.

    Возвращает:
        Шестнадцатеричный SHA-256 дайджест в нижнем регистре.
    """
    fields = {
        "operation_id": operation.operation_id,
        "thread_id": operation.thread_id,
        "client_id": operation.client_id,
        "action": operation.action,
        "connection_id": operation.connection_id,
        "expires_at": operation.expires_at.isoformat(),
        "contract_hash": operation.contract_hash,
        "details": operation.details,
    }
    return hashlib.sha256(canonical_json(fields).encode("utf-8")).hexdigest()
