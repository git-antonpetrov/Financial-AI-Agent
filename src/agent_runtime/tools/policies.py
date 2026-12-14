"""Реализует проверку политик доступа, подтверждений, лимитов и §13 read-only сверки."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import datetime as dt
from datetime import UTC
from decimal import Decimal, InvalidOperation
import re
from typing import Any

from pydantic import BaseModel

from ..privacy.models import TOKEN_REGEX, PrivacyDraftBinding
from ..shared.models import validate_identifier
from .connections import ConnectionRegistry, TrustedConnection, resolve_connection
from .contracts import OperationKind, ToolSpec
from .errors import (
    ConfirmationExpiredError,
    ConfirmationRequiredError,
    DomainConstraintError,
    IdempotencyConflictError,
    InsufficientPermissionsError,
    OperationRejectedError,
    PrivacyConsentRequiredError,
)


@dataclass(frozen=True, slots=True)
class ConfirmationEvidence:
    """Фиксирует подтверждение операции пользователем и привязку §13."""

    confirmed: bool = False
    operation_id: str | None = None
    draft_hash: str | None = None
    confirmed_at: dt.datetime | None = None
    expires_at: dt.datetime | None = None
    confirmed_connection_id: str | None = None
    confirmed_provider_id: str | None = None
    bound_parameters: Mapping[str, Any] = field(default_factory=dict)
    privacy_binding: PrivacyDraftBinding | None = None
    privacy_consent_granted: bool | None = None
    privacy_binding_expired_or_consumed: bool = False


@dataclass(frozen=True, slots=True)
class ToolPolicyContext:
    """Передаёт доверенный контекст вызывающего субъекта, повтора и согласия ПДн."""

    caller_client_id: str
    thread_id: str | None = None
    caller_permissions: frozenset[str] | None = None
    confirmation: ConfirmationEvidence | None = None
    is_retry: bool = False
    origin_connection_id: str | None = None
    origin_provider_id: str | None = None
    read_only_reconcile: bool = False
    privacy_consent_granted: bool = True
    now: dt.datetime | None = None


@dataclass(frozen=True, slots=True)
class ToolPolicyDecision:
    """Описывает подтверждённое решение политик перед вызовом адаптера."""

    allowed: bool
    tool: ToolSpec
    connection: TrustedConnection
    effective_permissions: frozenset[str]
    allowed_sensitive_fields: tuple[str, ...]
    read_only_reconcile_mode: bool = False
    confirmation_checked: bool = False


def _utc_now(now: dt.datetime | None) -> dt.datetime:
    """Возвращает текущее или переданное время строго в UTC."""
    current = now if now is not None else dt.datetime.now(UTC)
    if current.tzinfo is None:
        return current.replace(tzinfo=UTC)
    return current.astimezone(UTC)


def _parse_iso_utc(raw_value: str) -> dt.datetime:
    """Преобразует строковую отметку времени ISO-8601 в UTC ``datetime``."""
    text = raw_value.strip()
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    parsed = dt.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _extract_amount(validated_input: BaseModel) -> Decimal | None:
    """Извлекает денежную сумму операции для проверки лимитов подключения."""
    for field_name in ("amount", "initial_amount", "expected_returned_amount", "cost", "budget"):
        value = getattr(validated_input, field_name, None)
        if isinstance(value, Decimal):
            return value
    return None


def _normalize_compare_value(value: Any) -> Any:
    """Приводит сравниваемые значения параметров подтверждения к единой форме."""
    if isinstance(value, dt.datetime):
        return _utc_now(value).isoformat()
    if isinstance(value, dt.date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return value.quantize(Decimal("0.01")) if value.as_tuple().exponent >= -2 else value.normalize()
    if isinstance(value, Mapping):
        return {str(k): _normalize_compare_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return tuple(_normalize_compare_value(item) for item in value)
    if isinstance(value, tuple):
        return tuple(_normalize_compare_value(item) for item in value)
    return value


_CONTRACT_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def _bound_values_match(actual_raw: Any, expected_raw: Any) -> bool:
    """Сверяет значение валидированной модели с эталоном из ``bound_parameters``."""
    if isinstance(actual_raw, dt.datetime) and isinstance(expected_raw, str):
        raw_text = expected_raw.strip()
        iso_text = f"{raw_text[:-1]}+00:00" if raw_text.endswith("Z") else raw_text
        try:
            raw_dt = dt.datetime.fromisoformat(iso_text)
        except ValueError:
            return False
        if raw_dt.tzinfo is None:
            return False
        return _utc_now(actual_raw) == _utc_now(raw_dt)
    if isinstance(actual_raw, dt.date) and not isinstance(actual_raw, dt.datetime) and isinstance(expected_raw, str):
        try:
            return actual_raw == dt.date.fromisoformat(expected_raw.strip())
        except ValueError:
            return False
    if isinstance(actual_raw, Decimal) and isinstance(expected_raw, str):
        try:
            parsed_dec = Decimal(expected_raw.strip())
        except InvalidOperation:
            return False
        if not parsed_dec.is_finite():
            return False
        return _normalize_compare_value(actual_raw) == _normalize_compare_value(parsed_dec)
    return _normalize_compare_value(actual_raw) == _normalize_compare_value(expected_raw)


def _is_optional_empty_default(spec: ToolSpec, field_name: str, actual_raw: Any) -> bool:
    """Определяет, является ли значение пустым необязательным дефолтом модели входа."""
    field_info = spec.input_model.model_fields.get(field_name)
    if field_info is not None and field_info.is_required():
        return False
    return actual_raw is None or (isinstance(actual_raw, (tuple, list, dict)) and len(actual_raw) == 0)


def _check_bound_parameters(
    spec: ToolSpec,
    validated_input: BaseModel,
    bound_parameters: Mapping[str, Any],
) -> None:
    """Сверяет существенные параметры операции с подтверждённым черновиком."""
    if not bound_parameters:
        return
    fields_to_check: Sequence[str] = spec.confirmation_binding_fields or tuple(bound_parameters.keys())
    for field_name in fields_to_check:
        if not hasattr(validated_input, field_name) and field_name not in bound_parameters:
            continue
        actual_raw = getattr(validated_input, field_name, None)
        if field_name not in bound_parameters:
            if not _is_optional_empty_default(spec, field_name, actual_raw):
                raise OperationRejectedError(
                    f"Существенный параметр '{field_name}' отсутствует в подтверждении операции."
                )
            continue
        expected_raw = bound_parameters[field_name]
        if not _bound_values_match(actual_raw, expected_raw):
            if field_name == "idempotency_key":
                raise IdempotencyConflictError(
                    "Ключ идемпотентности не совпадает с подтверждёнными параметрами операции."
                )
            raise OperationRejectedError(
                f"Параметр '{field_name}' изменился после подтверждения операции."
            )


def _has_sensitive_disclosure_payload(spec: ToolSpec, validated_input: BaseModel) -> bool:
    """Определяет, передаются ли во входе чувствительные поля или токены ПДн."""
    for field_name in spec.disclosure_policy.sensitive_input_fields:
        value = getattr(validated_input, field_name, None)
        if isinstance(value, str) and value.strip():
            if spec.disclosure_policy.requires_explicit_privacy_consent:
                return True
            if TOKEN_REGEX.search(value) is not None:
                return True
    return False


def _validate_privacy_binding_metadata(
    binding: PrivacyDraftBinding,
    *,
    spec: ToolSpec,
    caller_client_id: str,
    thread_id: str | None,
    operation_id: str | None,
) -> None:
    """Проверяет неизменную принадлежность привязки §13 владельцу, потоку, домену и операции."""
    if binding.client_id != caller_client_id:
        raise InsufficientPermissionsError("Привязка подтверждения §13 принадлежит другому клиенту.")
    if thread_id is not None and binding.thread_id != thread_id:
        raise OperationRejectedError("Привязка подтверждения §13 относится к другому потоку диалога.")
    if binding.domain != spec.domain.value:
        raise OperationRejectedError("Привязка подтверждения §13 относится к другому финансовому домену.")
    if operation_id is not None and binding.operation_id != operation_id:
        raise OperationRejectedError("Идентификатор операции не совпадает с привязкой подтверждения §13.")


def evaluate_tool_policy(
    spec: ToolSpec,
    validated_input: BaseModel,
    connection_registry: ConnectionRegistry,
    policy_context: ToolPolicyContext,
) -> ToolPolicyDecision:
    """Выполняет комплексную проверку прав, подключения, подтверждения, TTL и §13 перед вызовом.

    Аргументы:
        spec: Зарегистрированная спецификация финансового инструмента.
        validated_input: Входная модель, прошедшая валидацию ``spec.input_model``.
        connection_registry: Реестр доверенных подключений.
        policy_context: Доверенный контекст вызова и подтверждения.

    Возвращает:
        Подтверждённое решение ``ToolPolicyDecision``.

    Вызывает:
        ToolExecutionError: Любое нарушение владельца, прав, подключения, согласия, TTL или ограничений.
    """
    caller_client_id = validate_identifier(policy_context.caller_client_id, field_name="caller_client_id")
    now = _utc_now(policy_context.now)
    confirmation = policy_context.confirmation

    input_client_id = getattr(validated_input, "client_id", None)
    if input_client_id is not None and input_client_id != caller_client_id:
        raise InsufficientPermissionsError(
            "Идентификатор клиента в параметрах инструмента не совпадает с доверенным владельцем."
        )

    if policy_context.caller_permissions is not None:
        missing_caller_perms = tuple(
            perm for perm in spec.required_permissions if perm not in policy_context.caller_permissions
        )
        if missing_caller_perms:
            raise InsufficientPermissionsError(
                f"Вызывающему контексту не хватает прав: {', '.join(missing_caller_perms)}."
            )

    input_is_retry = bool(getattr(validated_input, "is_retry", False))
    if input_is_retry and not policy_context.is_retry:
        raise OperationRejectedError("Повтор должен быть разрешён доверенным исполнителем.")
    if policy_context.is_retry and spec.requires_confirmation and not spec.retry_policy.idempotent:
        raise OperationRejectedError(
            "Операция не поддерживает безопасный автоматический повтор или сверку после отправки."
        )

    currency = getattr(validated_input, "currency", None)
    amount = _extract_amount(validated_input)
    requested_connection_id = getattr(validated_input, "connection_id", None)
    effective_is_retry = policy_context.is_retry or input_is_retry or spec.operation_kind == OperationKind.RECONCILE

    confirmed_connection_id = confirmation.confirmed_connection_id if confirmation is not None else None
    confirmed_provider_id = confirmation.confirmed_provider_id if confirmation is not None else None

    connection = resolve_connection(
        connection_registry,
        owner_client_id=caller_client_id,
        domain=spec.domain,
        requested_connection_id=requested_connection_id,
        required_permissions=spec.required_permissions,
        required_capabilities=spec.required_capabilities,
        disallow_read_only=spec.constraints.disallow_read_only_connection,
        allowed_environments=spec.constraints.allowed_environments,
        currency=currency,
        amount=amount,
        is_retry=effective_is_retry,
        bind_retry_to_origin=spec.retry_policy.bind_retry_to_origin_connection and (
            policy_context.is_retry or input_is_retry
        ),
        origin_connection_id=policy_context.origin_connection_id,
        origin_provider_id=policy_context.origin_provider_id,
        confirmed_connection_id=confirmed_connection_id,
        confirmed_provider_id=confirmed_provider_id,
        disambiguate_by_capabilities=spec.constraints.disambiguate_by_capabilities,
    )

    if spec.constraints.max_amount is not None and amount is not None and amount > spec.constraints.max_amount:
        raise DomainConstraintError("Сумма операции превышает допустимое ограничение инструмента.")

    if spec.constraints.requires_fresh_quote:
        quoted_at = getattr(validated_input, "quoted_at", None)
        quote_expires_at = getattr(validated_input, "quote_expires_at", None)
        if quote_expires_at is not None and now >= _utc_now(quote_expires_at):
            raise DomainConstraintError("Срок действия котировки истёк до отправки поручения.")
        if quoted_at is not None and now < _utc_now(quoted_at):
            raise DomainConstraintError("Котировка ещё не вступила в силу относительно текущего времени.")

    if spec.constraints.requires_contract_hash:
        raw_hash = getattr(validated_input, "contract_hash", None)
        normalized_hash = raw_hash.strip().lower() if isinstance(raw_hash, str) else ""
        if _CONTRACT_HASH_RE.fullmatch(normalized_hash) is None:
            raise DomainConstraintError(
                "Смарт-контракт требует корректный 64-символьный SHA-256 хэш (contract_hash)."
            )

    input_operation_id = getattr(validated_input, "operation_id", None)
    if confirmation is not None and confirmation.privacy_binding is not None:
        _validate_privacy_binding_metadata(
            confirmation.privacy_binding,
            spec=spec,
            caller_client_id=caller_client_id,
            thread_id=policy_context.thread_id,
            operation_id=input_operation_id,
        )

    binding_expired_or_consumed = False
    if confirmation is not None:
        if confirmation.privacy_binding_expired_or_consumed:
            binding_expired_or_consumed = True
        if confirmation.expires_at is not None and now >= _utc_now(confirmation.expires_at):
            binding_expired_or_consumed = True
        if confirmation.privacy_binding is not None:
            pb = confirmation.privacy_binding
            if pb.consumed or pb.read_only or now >= _parse_iso_utc(pb.expires_at):
                binding_expired_or_consumed = True

    read_only_reconcile_mode = False
    if spec.operation_kind == OperationKind.RECONCILE:
        explicit_ro = bool(policy_context.read_only_reconcile or getattr(validated_input, "read_only_receipt", False))
        # Без права записи и действующей привязки допустимо лишь чтение квитанции.
        write_permission = f"{spec.domain.value}:write"
        safe_read_only = (
            confirmation is None or not confirmation.confirmed or confirmation.privacy_binding is None
            or not policy_context.privacy_consent_granted or confirmation.privacy_consent_granted is False
            or write_permission not in connection.permissions
            or (
                policy_context.caller_permissions is not None
                and write_permission not in policy_context.caller_permissions
            )
        )
        if explicit_ro or binding_expired_or_consumed or connection.read_only or safe_read_only:
            if not spec.retry_policy.read_only_reconcile_only:
                raise ConfirmationExpiredError(
                    "Согласие на операцию истекло или погашено, а инструмент не поддерживает режим только чтения."
                )
            read_only_reconcile_mode = True
    elif spec.requires_confirmation:
        if confirmation is None or not confirmation.confirmed:
            raise ConfirmationRequiredError(
                "Для выполнения этой финансовой операции требуется явное подтверждение пользователя.",
                details={"tool_id": spec.tool_id, "connection_id": connection.connection_id},
            )
        if confirmation.confirmed_connection_id is None or confirmation.confirmed_provider_id is None:
            raise ConfirmationRequiredError("Подтверждение не привязано к конкретному подключению.")
        has_bound_params = bool(confirmation.bound_parameters)
        has_binding_proof = confirmation.privacy_binding is not None
        if not has_binding_proof and not has_bound_params:
            raise ConfirmationRequiredError("Отсутствуют подтверждённые параметры операции.")
        if policy_context.read_only_reconcile:
            if (
                not effective_is_retry
                or not spec.retry_policy.supports_reconcile
                or not spec.retry_policy.read_only_reconcile_only
            ):
                raise OperationRejectedError("Инструмент не поддерживает чтение квитанции.")
            if not has_bound_params and not (has_binding_proof and confirmation.privacy_binding_expired_or_consumed):
                raise ConfirmationRequiredError("Чтение квитанции требует подтверждённых параметров или привязки §13.")
            read_only_reconcile_mode = True
        if effective_is_retry and confirmation.privacy_binding is None and not read_only_reconcile_mode:
            raise PrivacyConsentRequiredError("Повтор требует действующей привязки согласия.")
        if binding_expired_or_consumed and not read_only_reconcile_mode:
            raise ConfirmationExpiredError(
                "Подтверждение или привязка согласия §13 просрочены или уже использованы.",
                details={"tool_id": spec.tool_id, "connection_id": connection.connection_id},
            )
        if (
            confirmation.operation_id is not None
            and input_operation_id is not None
            and confirmation.operation_id != input_operation_id
        ):
            raise OperationRejectedError("Идентификатор операции не совпадает с подтверждением.")
        _check_bound_parameters(spec, validated_input, confirmation.bound_parameters)

    consent_denied = (not policy_context.privacy_consent_granted) or (
        confirmation is not None and confirmation.privacy_consent_granted is False
    )
    if consent_denied and _has_sensitive_disclosure_payload(spec, validated_input):
        raise PrivacyConsentRequiredError(
            "Требуется явное согласие на раскрытие защищаемых реквизитов провайдеру."
        )

    effective_permissions = (
        frozenset(connection.permissions) & frozenset(policy_context.caller_permissions)
        if policy_context.caller_permissions is not None
        else connection.permissions
    )
    return ToolPolicyDecision(
        allowed=True,
        tool=spec,
        connection=connection,
        effective_permissions=effective_permissions,
        allowed_sensitive_fields=spec.disclosure_policy.sensitive_input_fields,
        read_only_reconcile_mode=read_only_reconcile_mode,
        confirmation_checked=spec.requires_confirmation,
    )


__all__ = [
    "ConfirmationEvidence",
    "ToolPolicyContext",
    "ToolPolicyDecision",
    "evaluate_tool_policy",
]
