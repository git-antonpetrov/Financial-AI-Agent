"""Реализует модельного автора декларативных спецификаций контрактов строго для исхода no_match."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ...privacy.engine import PrivacyEngine, get_active_privacy_context
from ...privacy.errors import PrivacyError
from ...privacy.models import PrivacyPrincipal, PrivacyScope, TrustZone
from ...privacy.egress import sanitize_exception_message
from ...shared.models import ModelCallError, validate_money
from .dates import parse_contract_datetime
from .models import (
    ALLOWED_CONTRACT_CAPABILITIES,
    ALLOWED_TRUSTED_ORACLES,
    DeclarativeContractSpec,
    DigitalAuthorError,
    StructuredDealConditions,
    canonical_json,
    validate_contract_token,
)

if TYPE_CHECKING:
    from .catalog import CatalogSearchResult

_MAX_AUTHOR_RESPONSE_LENGTH = 16_384

DIGITAL_AUTHOR_INSTRUCTION = """Ты — автор декларативных смарт-контрактов цифрового рубля.
На вход поступают ТОЛЬКО структурированные условия сделки и разрешённые возможности (ALLOWED_CONTRACT_CAPABILITIES).
Верни строгую декларативную спецификацию JSON строго по схеме.
Запрещено возвращать Python-код, циклы, вызовы функций или поля вне схемы.
Правила составления спецификации:
- condition_type: краткий идентификатор сценария (только буквы, цифры, _, ., -), например multi_event_escrow.
- timezone: часовой пояс IANA из переданных условий сделки.
- scheduled_at и expires_at: сроки в формате ISO-8601 с учётом часового пояса.
- required_events и allowed_events: обязательные и допустимые события из условий сделки.
- trusted_oracles и event_oracles: только оракулы из разрешённого белого списка allowed_trusted_oracles.
- on_execute: только "transfer_to_receiver".
- on_expire: только "refund_to_creator".
- allow_cancel: булево значение в соответствии с условиями сделки.
"""


class AuthorModel(Protocol):
    """Определяет вызов модели для составления декларативной спецификации контракта."""

    def generate_structured(
        self,
        instruction: str,
        message: str,
        *,
        response_schema: dict[str, Any],
    ) -> str:
        """Возвращает JSON декларативной спецификации по переданной схеме."""


class _AuthorSpecPayload(BaseModel):
    """Проверяет строгий JSON-ответ автора контрактов без произвольного кода."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    condition_type: str = Field(min_length=1, max_length=64)
    timezone: str = Field(min_length=1, max_length=64)
    scheduled_at: str | None = Field(default=None, max_length=64)
    expires_at: str | None = Field(default=None, max_length=64)
    required_events: list[str] = Field(min_length=0, max_length=8)
    allowed_events: list[str] = Field(min_length=0, max_length=8)
    trusted_oracles: list[str] = Field(min_length=1, max_length=16)
    event_oracles: dict[str, list[str]] = Field(default_factory=dict)
    on_execute: Literal["transfer_to_receiver"]
    on_expire: Literal["refund_to_creator"]
    allow_cancel: bool

    @field_validator("condition_type")
    @classmethod
    def _validate_condition(cls, value: str) -> str:
        """Проверяет тип условия на отсутствие инъекций и кода."""
        return validate_contract_token(value, field_name="condition_type")

    @field_validator("required_events", "allowed_events", "trusted_oracles")
    @classmethod
    def _validate_lists(cls, items: list[str]) -> list[str]:
        """Проверяет имена событий и оракулов на безопасность токена."""
        return [validate_contract_token(item, field_name="author_token") for item in items]

    @field_validator("event_oracles")
    @classmethod
    def _validate_event_oracles(cls, mapping: dict[str, list[str]]) -> dict[str, list[str]]:
        """Проверяет соответствие событий доверенным оракулам."""
        cleaned: dict[str, list[str]] = {}
        for event_name, oracles in mapping.items():
            clean_ev = validate_contract_token(event_name, field_name="event_oracles.key")
            cleaned[clean_ev] = [validate_contract_token(o, field_name="event_oracles.value") for o in oracles]
        return cleaned


_AUTHOR_RESPONSE_SCHEMA = _AuthorSpecPayload.model_json_schema()


class ContractAuthor:
    """Формирует декларативную спецификацию контракта только при исходе no_match."""

    def __init__(
        self,
        model: AuthorModel | None = None,
        *,
        privacy_engine: PrivacyEngine | None = None,
    ) -> None:
        """Сохраняет модельный адаптер, необязательный движок ПДн и счётчик вызовов."""
        self._model = model
        self._privacy_engine = privacy_engine
        self.calls = 0

    def bind_privacy_engine(self, privacy_engine: PrivacyEngine) -> None:
        """Подключает общий ``PrivacyEngine`` рантайма, если свой экземпляр не задан."""
        if self._privacy_engine is None:
            self._privacy_engine = privacy_engine

    def author_contract(
        self,
        conditions: StructuredDealConditions,
        *,
        catalog_result: CatalogSearchResult,
        capabilities: dict[str, Any] | None = None,
    ) -> DeclarativeContractSpec:
        """Строит декларативную спецификацию исключительно из структурированных условий.

        Аргументы:
            conditions: Проверенные структурированные условия сделки без произвольного текста.
            catalog_result: Результат предшествующего поиска в каталоге со статусом ``no_match``.
            capabilities: Разрешённые возможности платформы.

        Возвращает:
            Проверенную модель ``DeclarativeContractSpec`` без произвольного кода.

        Вызывает:
            DigitalAuthorError: Каталог не вернул ``no_match``, модель недоступна или ответ небезопасен.
        """
        if catalog_result.outcome != "no_match":
            raise DigitalAuthorError("Вызов автора контрактов запрещён: исход каталога отличен от no_match.")

        if self._model is None:
            raise DigitalAuthorError("Модель автора контрактов недоступна.")

        effective_caps = dict(ALLOWED_CONTRACT_CAPABILITIES if capabilities is None else capabilities)
        active = get_active_privacy_context()
        temp_engine: PrivacyEngine | None = None
        if self._privacy_engine is not None:
            engine = self._privacy_engine
            principal = (
                active.principal
                if active is not None and active.engine is engine
                else PrivacyPrincipal("contract-author", PrivacyScope.OPERATION, "author")
            )
        elif active is not None:
            engine = active.engine
            principal = active.principal
        else:
            temp_engine = PrivacyEngine.for_runtime()
            engine = temp_engine
            principal = PrivacyPrincipal("contract-author", PrivacyScope.OPERATION, "author")

        try:
            try:
                safe_conditions = engine.depersonalize_structured(
                    conditions.model_dump(mode="json"),
                    principal=principal,
                    trust_zone=TrustZone.USER_INPUT,
                    allow_existing_tokens=True,
                    field_path="conditions",
                )
                safe_caps = engine.depersonalize_structured(
                    effective_caps,
                    principal=principal,
                    trust_zone=TrustZone.TRUSTED_TOOL,
                    allow_existing_tokens=True,
                    field_path="allowed_capabilities",
                )
            except PrivacyError as exc:
                raise DigitalAuthorError(exc.safe_message) from None

            request_payload = canonical_json(
                {
                    "conditions": safe_conditions,
                    "allowed_capabilities": safe_caps,
                }
            )

            self.calls += 1
            try:
                with engine.use_principal(principal):
                    raw_reply = self._model.generate_structured(
                        DIGITAL_AUTHOR_INSTRUCTION,
                        request_payload,
                        response_schema=_AUTHOR_RESPONSE_SCHEMA,
                    )
                if not isinstance(raw_reply, str) or len(raw_reply) > _MAX_AUTHOR_RESPONSE_LENGTH:
                    raise DigitalAuthorError("Автор контрактов вернул недопустимый ответ.")
                parsed = _AuthorSpecPayload.model_validate_json(raw_reply)
            except PrivacyError as exc:
                raise DigitalAuthorError(exc.safe_message) from None
            except (ModelCallError, ValidationError, ValueError) as exc:
                if isinstance(exc, DigitalAuthorError):
                    raise
                raise DigitalAuthorError(
                    "Автор контрактов вернул некорректную или небезопасную спецификацию."
                ) from None
        finally:
            if temp_engine is not None:
                temp_engine.close()

        return _build_and_verify_authored_spec(conditions, parsed, effective_caps)


def _build_and_verify_authored_spec(
    conditions: StructuredDealConditions,
    authored: _AuthorSpecPayload,
    capabilities: dict[str, Any],
) -> DeclarativeContractSpec:
    """Сверяет декларативный ответ автора с исходными условиями и возможностями платформы."""
    if authored.timezone.strip() != conditions.timezone.strip():
        raise DigitalAuthorError("Автор контрактов изменил часовой пояс сделки.")

    if conditions.allow_cancel is not None and authored.allow_cancel != conditions.allow_cancel:
        raise DigitalAuthorError("Автор контрактов изменил правило допустимости отмены.")

    if conditions.condition_type is not None and authored.condition_type != conditions.condition_type:
        raise DigitalAuthorError("Автор контрактов изменил тип условия сделки.")
    if set(authored.required_events) != set(conditions.required_events):
        raise DigitalAuthorError("Автор контрактов изменил обязательные события сделки.")

    allowed_events = tuple(authored.allowed_events or authored.required_events)
    if set(allowed_events) != set(conditions.required_events):
        raise DigitalAuthorError("Автор контрактов изменил список допустимых событий.")
    event_oracles = _verify_event_oracles(conditions, authored, allowed_events, capabilities)

    if conditions.scheduled_at is None and authored.scheduled_at is not None:
        raise DigitalAuthorError("Автор контрактов добавил время исполнения, которого не было в условиях сделки.")
    scheduled_dt = _verify_authored_datetime(conditions.scheduled_at, authored.scheduled_at, authored.timezone)
    expires_dt = _verify_authored_datetime(conditions.expires_at, authored.expires_at, authored.timezone)

    try:
        return DeclarativeContractSpec(
            template_id="authored_custom_contract",
            template_version="1.0.0",
            condition_type=authored.condition_type,
            amount=validate_money(conditions.amount, require_positive=True),
            timezone=authored.timezone,
            scheduled_at=scheduled_dt,
            expires_at=expires_dt,
            required_events=tuple(authored.required_events),
            allowed_events=allowed_events,
            trusted_oracles=tuple(authored.trusted_oracles),
            event_oracles=event_oracles,
            on_execute=authored.on_execute,
            on_expire=authored.on_expire,
            allow_cancel=authored.allow_cancel,
            source="contract_author",
        )
    except ValueError as exc:
        raise DigitalAuthorError(
            f"Спецификация автора не прошла структурную проверку: {sanitize_exception_message(exc)}"
        ) from None


def _verify_event_oracles(
    conditions: StructuredDealConditions,
    authored: _AuthorSpecPayload,
    allowed_events: tuple[str, ...],
    capabilities: dict[str, Any],
) -> dict[str, tuple[str, ...]]:
    """Проверяет источники и сохраняет заданные пользователем ограничения для каждого события."""
    trusted = set(authored.trusted_oracles)
    platform_oracles = set(capabilities.get("allowed_trusted_oracles", ALLOWED_TRUSTED_ORACLES))
    if not trusted.issubset(platform_oracles):
        raise DigitalAuthorError("Автор контрактов предложил недоверенный источник событий.")
    if conditions.trusted_oracles and trusted != set(conditions.trusted_oracles):
        raise DigitalAuthorError("Автор контрактов изменил список доверенных источников событий.")
    if (conditions.event_oracles.keys() | authored.event_oracles.keys()) - set(allowed_events):
        raise DigitalAuthorError("Источники указаны для события, которого нет в условиях сделки.")

    verified: dict[str, tuple[str, ...]] = {}
    for event in allowed_events:
        sources = authored.event_oracles.get(event, authored.trusted_oracles)
        if not sources or not set(sources).issubset(trusted):
            raise DigitalAuthorError(f"Для события {event} указан неразрешённый оракул.")
        expected = conditions.event_oracles.get(event, conditions.trusted_oracles)
        if (event in conditions.event_oracles or expected) and set(sources) != set(expected):
            raise DigitalAuthorError(f"Автор контрактов изменил доверенные источники события {event}.")
        verified[event] = tuple(sources)
    return verified


def _verify_authored_datetime(requested: str | None, authored: str | None, timezone: str) -> datetime | None:
    """Сохраняет заданный пользователем момент и проверяет совпадение даты автора по UTC."""
    try:
        original = parse_contract_datetime(requested, timezone)
        proposed = parse_contract_datetime(authored, timezone)
    except ValueError as exc:
        raise DigitalAuthorError(
            f"Некорректная дата или часовой пояс в спецификации: {sanitize_exception_message(exc)}"
        ) from None
    if original is not None and proposed is not None and original.astimezone(UTC) != proposed.astimezone(UTC):
        raise DigitalAuthorError("Автор контрактов изменил время исполнения или срок действия сделки.")
    return original if original is not None else proposed
