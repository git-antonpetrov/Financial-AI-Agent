"""Определяет модели, константы возможностей и исключения контура DSL смарт-контрактов цифрового рубля."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ...shared.models import validate_money

DigitalEnvironment = Literal["simulation", "real", "local", "custom"]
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


@dataclass(frozen=True, slots=True)
class DigitalAdapterCapabilities:
    """Описывает поддерживаемые возможности контура смарт-контрактов цифрового рубля."""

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
    supports_contract_authoring: bool = True
    supports_dsl_sandbox: bool = True
    supports_template_catalog: bool = True
    supports_local_contract_hash: bool = True
    read_only: bool = False
    environment: DigitalEnvironment = "custom"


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


class DigitalCatalogError(Exception):
    """Обозначает ошибку доступа, чтения или формата локального каталога шаблонов."""


class DigitalValidationError(Exception):
    """Обозначает отказ валидации, компиляции или симуляции смарт-контракта."""


class DigitalAuthorError(Exception):
    """Обозначает сбой или недопустимый вызов автора смарт-контрактов."""


def _json_default(value: object) -> str:
    """Сериализует конечные ``Decimal`` в строку и отклоняет неконечные значения."""
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("Неконечное значение Decimal не может быть сериализовано в JSON.")
        return str(value)
    raise TypeError(f"Объект типа {type(value).__name__} не поддерживается в canonical_json.")


def canonical_json(value: object) -> str:
    """Сериализует JSON-объект детерминированно для хэширования и передачи автору.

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
