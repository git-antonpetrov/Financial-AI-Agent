"""Выполняет финансовые инструменты через единый конвейер политик, ПДн и аудита."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import datetime as dt
from datetime import UTC
import logging
import re
import threading
import time
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ValidationError

from ..privacy.classifier import PrivacyClassifier
from ..privacy.context import DetectionContext
from ..privacy.detector import PrivacyDetector
from ..privacy.engine import PrivacyEngine
from ..privacy.errors import PrivacyAuthSecretInputError, PrivacyBindingError
from ..privacy.models import TOKEN_REGEX, EntityCategory, EntityHandling, PrivacyPrincipal, PrivacyScope, TrustZone
from ..privacy.policies import PRESERVED_STRUCTURED_FIELDS, permits_tool_token
from ..privacy.validator import PrivacyLogFilter, sanitize_exception_message, sanitize_log_text
from ..shared.models import (
    mask_account_number,
    mask_card_number,
    mask_wallet_number,
    sanitize_card_text,
    validate_identifier,
)
from .connections import _SECRET_VALUE_RE, ConnectionEnvironment, ConnectionRegistry, TrustedConnection
from .contracts import (
    OperationKind,
    OperationLifecycleState,
    OrderOutcomeOutput,
    ReconcileOrderOutput,
    ToolDomain,
    ToolSpec,
    normalize_lifecycle_state,
)
from .errors import (
    DomainConstraintError,
    IdempotencyConflictError,
    InsufficientPermissionsError,
    InternalExecutionError,
    InvalidProviderResponseError,
    InvalidToolParametersError,
    OperationRejectedError,
    PrivacyConsentRequiredError,
    ProviderUnavailableError,
    ToolExecutionError,
    ToolNotFoundError,
    ToolTimeoutError,
    UncertainOutcomeError,
    tool_error_from_code,
)
from .policies import ToolPolicyContext, ToolPolicyDecision, evaluate_tool_policy
from .registry import ToolRegistry
from .results import ToolAuditRecord, ToolErrorView, ToolExecutionResult

_AUDIT_LOGGER_NAME = "agent_runtime.tools.audit"


@dataclass(frozen=True, slots=True)
class AdapterCallContext:
    """Передаёт адаптеру провайдера безопасный контекст одного разрешённого вызова."""

    tool_id: str
    domain: ToolDomain
    tool_name: str
    operation_kind: OperationKind
    caller_client_id: str
    connection_id: str
    provider_id: str
    environment: ConnectionEnvironment
    correlation_id: str
    thread_id: str | None = None
    is_retry: bool = False
    read_only_reconcile: bool = False
    now: dt.datetime | None = None


@dataclass(frozen=True, slots=True)
class AdapterResponse:
    """Описывает нормализованный ответ адаптера до валидации выходной схемы."""

    data: dict[str, Any]
    lifecycle_state: OperationLifecycleState = OperationLifecycleState.COMPLETED
    financial_effect_occurred: bool = False
    operation_id: str | None = None
    external_id: str | None = None
    safe_reconcile_supported: bool = False
    is_partial: bool = False
    freshness: str | None = None
    untrusted_external_data: bool = True


class AdapterRegistry:
    """Хранит зарегистрированные адаптеры провайдеров с привязкой к ``connection_id``."""

    def __init__(self) -> None:
        """Инициализирует потокобезопасный реестр адаптеров провайдеров."""
        self._lock = threading.RLock()
        self._adapters: dict[tuple[ToolDomain | None, str], Any] = {}
        self._by_connection: dict[str, Any] = {}

    def register(
        self,
        adapter: Any,
        *,
        connection_id: str | None = None,
        domain: ToolDomain | str | None = None,
        replace_existing: bool = False,
    ) -> Any:
        """Регистрирует адаптер для конкретного ``connection_id`` и необязательного домена.

        Аргументы:
            adapter: Экземпляр адаптера с методом ``execute(context, payload)``.
            connection_id: Идентификатор подключения (по умолчанию берётся из ``adapter.connection_id``).
            domain: Домен адаптера (по умолчанию берётся из ``adapter.domain``).
            replace_existing: Заменять ли ранее зарегистрированный адаптер для того же ключа.

        Возвращает:
            Зарегистрированный объект адаптера.

        Вызывает:
            TypeError: Адаптер не реализует вызываемый метод ``execute``.
            ValueError: Отсутствует или конфликтует ``connection_id``.
        """
        if not callable(getattr(adapter, "execute", None)):
            raise TypeError("Адаптер провайдера обязан реализовывать метод execute(context, payload).")
        resolved_conn_id = connection_id if connection_id is not None else getattr(adapter, "connection_id", None)
        clean_conn = validate_identifier(resolved_conn_id, field_name="connection_id")
        raw_domain = domain if domain is not None else getattr(adapter, "domain", None)
        target_domain = (
            raw_domain
            if isinstance(raw_domain, ToolDomain)
            else (ToolDomain(raw_domain) if raw_domain is not None else None)
        )
        key = (target_domain, clean_conn)
        with self._lock:
            if not replace_existing and key in self._adapters:
                raise ValueError(f"Адаптер для подключения '{clean_conn}' уже зарегистрирован.")
            self._adapters[key] = adapter
            self._by_connection[clean_conn] = adapter
            return adapter

    def get(self, connection_id: str, *, domain: ToolDomain | str | None = None) -> Any | None:
        """Возвращает адаптер для указанного подключения и домена либо ``None``."""
        clean_conn = validate_identifier(connection_id, field_name="connection_id")
        target_domain = (
            domain if isinstance(domain, ToolDomain) else (ToolDomain(domain) if domain is not None else None)
        )
        with self._lock:
            if target_domain is not None and (target_domain, clean_conn) in self._adapters:
                return self._adapters[(target_domain, clean_conn)]
            if (None, clean_conn) in self._adapters:
                return self._adapters[(None, clean_conn)]
            if target_domain is None:
                return self._by_connection.get(clean_conn)
            return None

    def require(self, connection_id: str, *, domain: ToolDomain | str | None = None) -> Any:
        """Возвращает адаптер для подключения или вызывает ``ProviderUnavailableError``."""
        adapter = self.get(connection_id, domain=domain)
        if adapter is None:
            raise ProviderUnavailableError(
                "Исполнительный адаптер для выбранного подключения не зарегистрирован.",
                details={"connection_id": connection_id},
            )
        return adapter


def _validate_order_outcome(
    output: OrderOutcomeOutput | ReconcileOrderOutput, lifecycle: OperationLifecycleState,
) -> None:
    """Отсекает неполные и противоречивые сведения о заявке до изменения резерва."""
    if isinstance(output, ReconcileOrderOutput) and not output.found:
        if lifecycle != OperationLifecycleState.UNCERTAIN or any(
            value is not None for value in (
                output.status, output.order_status, output.filled_quantity, output.executed_amount,
                output.remaining_quantity, output.reserved_amount,
            )
        ):
            raise InvalidProviderResponseError("Ответ об отсутствии заявки содержит данные исполнения.")
        return
    if (
        lifecycle not in {
            OperationLifecycleState.PENDING, OperationLifecycleState.PARTIAL, OperationLifecycleState.COMPLETED,
            OperationLifecycleState.CANCELLED, OperationLifecycleState.REJECTED,
        }
        or output.status != lifecycle
        or output.filled_quantity is None
        or output.executed_amount is None
        or (output.order_status is not None and normalize_lifecycle_state(output.order_status) != lifecycle)
    ):
        raise InvalidProviderResponseError("Провайдер не подтвердил согласованное состояние заявки.")


def _ensure_audit_logger(logger: logging.Logger | None) -> logging.Logger:
    """Подключает ``PrivacyLogFilter`` к аудиторскому логгеру без дублирования фильтра."""
    target = logger if logger is not None else logging.getLogger(_AUDIT_LOGGER_NAME)
    if not any(isinstance(flt, PrivacyLogFilter) for flt in target.filters):
        target.addFilter(PrivacyLogFilter())
    return target


_FALLBACK_AUTH_DETECTOR = PrivacyDetector()
_FALLBACK_AUTH_CLASSIFIER = PrivacyClassifier()
_NUMERIC_DEST_RE = re.compile(r"^[\d\s\-]+$")


def _scan_input_secrets(
    value: Any,
    *,
    privacy_engine: PrivacyEngine | None,
    principal: PrivacyPrincipal | None,
    field_path: str | None = None,
) -> None:
    """Проверяет строковые поля входа на случайное попадание секретов и учётных данных."""
    if isinstance(value, str):
        if not value:
            return
        if privacy_engine is not None:
            privacy_engine.scan_user_input_or_raise(value, principal=principal, field_path=field_path)
            return
        if _SECRET_VALUE_RE.search(value) is not None:
            raise PrivacyAuthSecretInputError()
        ctx = DetectionContext(
            principal=principal,
            trust_zone=TrustZone.USER_INPUT,
            field_path=field_path,
        )
        raw_spans = _FALLBACK_AUTH_DETECTOR.detect(value, context=ctx)
        spans = _FALLBACK_AUTH_CLASSIFIER.classify_and_resolve(raw_spans, text=value, context=ctx)
        if any(
            span.category == EntityCategory.AUTH_SECRET or span.handling == EntityHandling.IRREVERSIBLE_REJECT
            for span in spans
        ):
            raise PrivacyAuthSecretInputError()
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            child_path = f"{field_path}.{key}" if field_path else str(key)
            _scan_input_secrets(item, privacy_engine=privacy_engine, principal=principal, field_path=child_path)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _scan_input_secrets(item, privacy_engine=privacy_engine, principal=principal, field_path=field_path)


def _contains_token_in_non_sensitive_fields(
    payload: Mapping[str, Any],
    *,
    allowed_fields: Sequence[str],
) -> str | None:
    """Обнаруживает токен ПДн в полях, не разрешённых для раскрытия адаптеру."""
    allowed = set(allowed_fields)
    for key, value in payload.items():
        if key in allowed:
            continue
        if _has_token_recursive(value):
            return key
    return None


def _permits_disclosure(field_name: str, value: str, payload: BaseModel) -> bool:
    """Допускает одиночный токен только категории, подходящей для выбранного реквизита."""
    if field_name == "destination":
        category = {
            "card": EntityCategory.CARD, "phone": EntityCategory.PHONE, "account": EntityCategory.ACCOUNT,
        }.get(getattr(payload, "transfer_type", None))
        return category is not None and permits_tool_token(value, category)
    if field_name == "recipient":
        return permits_tool_token(value, EntityCategory.ORG, EntityCategory.PERSON)
    if field_name == "receiver_identifier" or field_name.endswith("wallet_id"):
        return permits_tool_token(value, EntityCategory.WALLET)
    if field_name.endswith("account_id"):
        return permits_tool_token(value, EntityCategory.ACCOUNT)
    if field_name == "card_id":
        return permits_tool_token(value, EntityCategory.CARD)
    return False


def _has_token_recursive(value: Any) -> bool:
    """Рекурсивно проверяет наличие токена формата ``[TAG_seq_hex]``."""
    if isinstance(value, str):
        return TOKEN_REGEX.search(value) is not None
    if isinstance(value, Mapping):
        return any(_has_token_recursive(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_has_token_recursive(item) for item in value)
    return False


def _mask_card_preserve(value: str) -> str:
    """Маскирует сырой номер карты, сохраняя уже замаскированное представление."""
    if "*" in value:
        return value
    digits = "".join(ch for ch in value if ch.isdigit())
    if len(digits) < 13:
        return "****"
    return f"{digits[:4]}{'*' * max(4, len(digits) - 8)}{digits[-4:]}"


def _mask_destination_value(value: str, *, preserve_masked: bool) -> str:
    """Маскирует номер карты или банковского счёта в реквизите получателя без искажения телефона."""
    stripped = value.strip()
    if stripped.startswith("+") or "@" in stripped:
        return value
    if "*" in stripped:
        compact = stripped.replace(" ", "").replace("-", "")
        if len(compact) >= 13 and any(ch.isdigit() for ch in compact):
            return _mask_card_preserve(stripped) if preserve_masked else mask_card_number(stripped)
        return stripped
    if _NUMERIC_DEST_RE.fullmatch(stripped) is not None:
        digits = "".join(ch for ch in stripped if ch.isdigit())
        if 13 <= len(digits) <= 19:
            return _mask_card_preserve(digits) if preserve_masked else mask_card_number(digits)
        if 20 <= len(digits) <= 25:
            return mask_account_number(digits)
    return sanitize_card_text(value) or value


def _mask_string_field(
    value: str,
    *,
    field_name: str,
    preserve_masked: bool,
) -> str | None:
    """Применяет доменное маскирование к строковому полю из ``mask_fields``."""
    lower_field = field_name.lower()
    if lower_field.endswith("_id"):
        return None
    if "card" in lower_field:
        return _mask_card_preserve(value) if preserve_masked else mask_card_number(value)
    if "account" in lower_field:
        return mask_account_number(value)
    if "wallet" in lower_field:
        return mask_wallet_number(value)
    if lower_field == "destination":
        return _mask_destination_value(value, preserve_masked=preserve_masked)
    if lower_field == "recipient":
        return sanitize_card_text(value) or "****"
    return None


def _sanitize_trusted_masked_output(
    node: Any,
    *,
    field_name: str | None = None,
    mask_fields: tuple[str, ...] = (),
) -> Any:
    """Удаляет auth-секреты и гарантирует маскирование реквизитов для доменных оркестраторов."""
    if isinstance(node, Mapping):
        return {
            key: _sanitize_trusted_masked_output(val, field_name=str(key), mask_fields=mask_fields)
            for key, val in node.items()
        }
    if isinstance(node, list):
        return [_sanitize_trusted_masked_output(item, field_name=field_name, mask_fields=mask_fields) for item in node]
    if isinstance(node, tuple):
        return [
            _sanitize_trusted_masked_output(item, field_name=field_name, mask_fields=mask_fields) for item in node
        ]
    if isinstance(node, str):
        cleaned = _SECRET_VALUE_RE.sub("[SECRET_REDACTED]", node)
        if field_name and field_name in mask_fields:
            masked = _mask_string_field(cleaned, field_name=field_name, preserve_masked=True)
            if masked is not None:
                return masked
        return cleaned
    return node


def _fallback_sanitize_output(node: Any, *, field_name: str | None = None, mask_fields: tuple[str, ...] = ()) -> Any:
    """Выполняет базовую очистку строк и масок без ``PrivacyEngine``, сохраняя типы и ID."""
    if isinstance(node, Mapping):
        return {
            key: _fallback_sanitize_output(val, field_name=str(key), mask_fields=mask_fields)
            for key, val in node.items()
        }
    if isinstance(node, list):
        return [_fallback_sanitize_output(item, field_name=field_name, mask_fields=mask_fields) for item in node]
    if isinstance(node, tuple):
        return [_fallback_sanitize_output(item, field_name=field_name, mask_fields=mask_fields) for item in node]
    if isinstance(node, str):
        if field_name and field_name in mask_fields:
            masked = _mask_string_field(node, field_name=field_name, preserve_masked=False)
            if masked is not None:
                lower_field = field_name.lower()
                if "account" in lower_field or "wallet" in lower_field:
                    return masked
                return sanitize_log_text(masked)
        if field_name and field_name in PRESERVED_STRUCTURED_FIELDS:
            return node
        return sanitize_log_text(node)
    return node


def _extract_input_operation_id(raw_args: Mapping[str, Any]) -> str | None:
    """Безопасно извлекает ``operation_id`` или ``idempotency_key`` из входных аргументов для аудита."""
    for key in ("operation_id", "idempotency_key"):
        value = raw_args.get(key)
        if isinstance(value, str) and value.strip():
            try:
                return validate_identifier(value, field_name=key)
            except ValueError:
                return None
    return None


class ToolExecutor:
    """Исполняет зарегистрированные инструменты через политики, выборочный ПДн-доступ и аудит."""

    def __init__(
        self,
        tool_registry: ToolRegistry,
        connection_registry: ConnectionRegistry,
        adapter_registry: AdapterRegistry,
        *,
        privacy_engine: PrivacyEngine | None = None,
        audit_logger: logging.Logger | None = None,
    ) -> None:
        """Инициализирует исполнитель инструментов с реестрами и аудиторским логгером."""
        self._tool_registry = tool_registry
        self._connection_registry = connection_registry
        self._adapter_registry = adapter_registry
        self._privacy_engine = privacy_engine
        self._audit_logger = _ensure_audit_logger(audit_logger)

    @property
    def tool_registry(self) -> ToolRegistry:
        """Возвращает общий реестр ToolRegistry для инициализации доменных графов."""
        return self._tool_registry

    @property
    def connection_registry(self) -> ConnectionRegistry:
        """Возвращает общий реестр ConnectionRegistry для инициализации доменных графов."""
        return self._connection_registry

    @property
    def adapter_registry(self) -> AdapterRegistry:
        """Возвращает общий реестр AdapterRegistry для инициализации доменных графов."""
        return self._adapter_registry

    def provider_for(self, domain: ToolDomain, client_id: str, connection_id: str) -> str | None:
        """Возвращает доверенного провайдера для фиксации и проверки привязки черновика."""
        connection = self._connection_registry.get(connection_id, owner_client_id=client_id, domain=domain)
        return connection.provider_id if connection is not None else None

    def _resolve_spec(
        self,
        *,
        tool_id: str | None,
        domain: ToolDomain | str | None,
        name: str | None,
    ) -> ToolSpec:
        """Находит спецификацию инструмента по ``tool_id`` или по паре ``(domain, name)``."""
        if tool_id is not None:
            return self._tool_registry.get(tool_id)
        if domain is not None and name is not None:
            return self._tool_registry.resolve(domain, name)
        raise ToolNotFoundError("Не указан идентификатор инструмента или пара (domain, name).")

    def _resolve_sensitive_fields(
        self,
        spec: ToolSpec,
        validated_input: BaseModel,
        *,
        allowed_fields: tuple[str, ...],
        privacy_principal: PrivacyPrincipal | None,
        extra_allowed_principals: Sequence[PrivacyPrincipal],
    ) -> BaseModel:
        """Выборочно восстанавливает только разрешённые токены ПДн без передачи хранилища адаптеру."""
        raw_payload = validated_input.model_dump(mode="python")
        bad_field = _contains_token_in_non_sensitive_fields(raw_payload, allowed_fields=allowed_fields)
        if bad_field is not None:
            raise InvalidToolParametersError(
                f"Поле '{bad_field}' не допускает передачу токенов ПДн."
            )

        changed = False
        for field_name in allowed_fields:
            if field_name not in raw_payload:
                continue
            value = raw_payload[field_name]
            if not isinstance(value, str) or TOKEN_REGEX.search(value) is None:
                continue
            if self._privacy_engine is None or privacy_principal is None:
                raise PrivacyConsentRequiredError(
                    "Не задан движок и владелец ПДн для восстановления защищаемого реквизита."
                )
            if not _permits_disclosure(field_name, value, validated_input):
                raise InsufficientPermissionsError("Категория токена не разрешена для этого реквизита.")
            try:
                resolved = self._privacy_engine.resolve_token(
                    value.strip(),
                    principal=privacy_principal,
                    allowed_principals=extra_allowed_principals,
                    strict=True,
                )
            except PrivacyBindingError as exc:
                raise InsufficientPermissionsError(exc.safe_message) from None
            raw_payload[field_name] = resolved
            changed = True

        if not changed:
            return validated_input
        try:
            return spec.input_model.model_validate(raw_payload)
        except ValidationError as exc:
            raise InvalidToolParametersError(sanitize_exception_message(exc)) from None

    def _validate_and_sanitize_output(
        self,
        spec: ToolSpec,
        raw_response: Any,
        *,
        privacy_principal: PrivacyPrincipal | None,
        extra_allowed_principals: Sequence[PrivacyPrincipal],
        preserve_masked_output: bool = False,
    ) -> tuple[BaseModel, AdapterResponse | None]:
        """Проверяет выход адаптера по ``output_model`` и обезличивает/санитизирует его."""
        adapter_meta: AdapterResponse | None = raw_response if isinstance(raw_response, AdapterResponse) else None
        raw_data = adapter_meta.data if adapter_meta is not None else raw_response
        if isinstance(raw_data, BaseModel):
            raw_dict = raw_data.model_dump(mode="python")
        elif isinstance(raw_data, Mapping):
            raw_dict = dict(raw_data)
        else:
            raise InvalidProviderResponseError("Провайдер вернул ответ в неподдерживаемом формате.")

        try:
            validated_output = spec.output_model.model_validate(raw_dict)
        except ValidationError as exc:
            raise InvalidProviderResponseError(sanitize_exception_message(exc)) from None

        if not spec.disclosure_policy.depersonalize_output and not preserve_masked_output:
            return validated_output, adapter_meta

        python_payload = validated_output.model_dump(mode="python")
        if preserve_masked_output:
            sanitized_payload = _sanitize_trusted_masked_output(
                python_payload,
                mask_fields=spec.disclosure_policy.mask_fields,
            )
        elif self._privacy_engine is not None and privacy_principal is not None:
            sanitized_payload = self._privacy_engine.depersonalize_structured(
                python_payload,
                principal=privacy_principal,
                trust_zone=TrustZone.TRUSTED_TOOL,
                allow_existing_tokens=True,
                allowed_principals=extra_allowed_principals,
            )
        else:
            sanitized_payload = _fallback_sanitize_output(
                python_payload,
                mask_fields=spec.disclosure_policy.mask_fields,
            )

        try:
            sanitized_model = spec.output_model.model_validate(sanitized_payload)
        except ValidationError as exc:
            raise InvalidProviderResponseError(sanitize_exception_message(exc)) from None
        return sanitized_model, adapter_meta

    def _emit_audit(self, record: ToolAuditRecord) -> None:
        """Записывает безопасную запись аудита в логгер ``agent_runtime.tools.audit``."""
        self._audit_logger.info("tool_audit %s", record.model_dump_json())

    def execute(
        self,
        *,
        tool_id: str | None = None,
        domain: ToolDomain | str | None = None,
        name: str | None = None,
        arguments: BaseModel | Mapping[str, Any],
        policy_context: ToolPolicyContext,
        privacy_principal: PrivacyPrincipal | None = None,
        extra_allowed_principals: Sequence[PrivacyPrincipal] = (),
        correlation_id: str | None = None,
        preserve_masked_output: bool = False,
    ) -> ToolExecutionResult:
        """Выполняет инструмент по полному защищённому конвейеру и возвращает ``ToolExecutionResult``.

        Аргументы:
            tool_id: Стабильный идентификатор инструмента (альтернатива паре ``domain``/``name``).
            domain: Домен инструмента при разрешении по имени.
            name: Имя инструмента внутри домена.
            arguments: Входные аргументы в виде словаря или ``BaseModel``.
            policy_context: Доверенный контекст владельца, прав и подтверждения.
            privacy_principal: Контекст владельца ПДн для выборочного восстановления и обезличивания.
            extra_allowed_principals: Дополнительные разрешённые области ПДн того же клиента.
            correlation_id: Необязательный идентификатор трассировки запроса.

        Возвращает:
            Структурированный объект ``ToolExecutionResult`` с безопасным ``ToolAuditRecord``.
        """
        started = time.monotonic()
        corr_id = (
            validate_identifier(correlation_id, field_name="correlation_id")
            if correlation_id is not None
            else str(uuid4())
        )
        raw_args: dict[str, Any] = (
            arguments.model_dump(mode="python")
            if isinstance(arguments, BaseModel)
            else (dict(arguments) if isinstance(arguments, Mapping) else {})
        )
        input_op_id = _extract_input_operation_id(raw_args)

        spec: ToolSpec | None = None
        decision: ToolPolicyDecision | None = None
        connection: TrustedConnection | None = None
        external_called = False
        retry_prevented = False
        permission_checked = False
        confirmation_checked = False
        lifecycle_state = OperationLifecycleState.FAILED
        financial_effect_occurred = False
        safe_reconcile_supported = False
        is_partial = False
        freshness: str | None = None
        external_id: str | None = None
        operation_id: str | None = input_op_id
        untrusted_external = True

        try:
            spec = self._resolve_spec(tool_id=tool_id, domain=domain, name=name)
            untrusted_external = spec.disclosure_policy.untrusted_external_data
            safe_reconcile_supported = spec.retry_policy.supports_reconcile

            if not isinstance(arguments, (BaseModel, Mapping)):
                raise InvalidToolParametersError("Аргументы инструмента должны передаваться как модель или словарь.")

            try:
                validated_input = spec.input_model.model_validate(raw_args)
            except ValidationError as exc:
                raise InvalidToolParametersError(sanitize_exception_message(exc)) from None

            try:
                _scan_input_secrets(
                    raw_args,
                    privacy_engine=self._privacy_engine,
                    principal=privacy_principal,
                )
            except PrivacyAuthSecretInputError as exc:
                raise InvalidToolParametersError(exc.safe_message) from None

            try:
                decision = evaluate_tool_policy(
                    spec,
                    validated_input,
                    self._connection_registry,
                    policy_context,
                )
            except (OperationRejectedError, IdempotencyConflictError):
                if policy_context.is_retry or bool(getattr(validated_input, "is_retry", False)):
                    retry_prevented = True
                raise

            connection = decision.connection
            permission_checked = True
            confirmation_checked = decision.confirmation_checked

            for principal in (privacy_principal, *extra_allowed_principals):
                if principal is not None and principal.owner_client_id != connection.owner_client_id:
                    raise InsufficientPermissionsError("Владелец данных не совпадает с владельцем подключения.")
                if (
                    principal is not None and principal.scope == PrivacyScope.DIALOG
                    and policy_context.thread_id is not None and principal.scope_id != policy_context.thread_id
                ):
                    raise InsufficientPermissionsError("Область данных относится к другому диалогу.")
            adapter = self._adapter_registry.require(connection.connection_id, domain=spec.domain)
            if (
                getattr(adapter, "provider_id", None) != connection.provider_id
                or getattr(adapter, "connection_id", None) != connection.connection_id
                or getattr(adapter, "domain", None) != spec.domain
            ):
                raise ProviderUnavailableError("Адаптер не соответствует доверенному подключению.")
            adapter_input = self._resolve_sensitive_fields(
                spec,
                validated_input,
                allowed_fields=decision.allowed_sensitive_fields,
                privacy_principal=privacy_principal,
                extra_allowed_principals=extra_allowed_principals,
            )

            call_context = AdapterCallContext(
                tool_id=spec.tool_id,
                domain=spec.domain,
                tool_name=spec.name,
                operation_kind=spec.operation_kind,
                caller_client_id=policy_context.caller_client_id,
                connection_id=connection.connection_id,
                provider_id=connection.provider_id,
                environment=connection.environment,
                correlation_id=corr_id,
                thread_id=policy_context.thread_id,
                is_retry=policy_context.is_retry or bool(getattr(validated_input, "is_retry", False)),
                read_only_reconcile=decision.read_only_reconcile_mode,
                now=policy_context.now or dt.datetime.now(UTC),
            )

            external_called = True
            try:
                raw_response = adapter.execute(call_context, adapter_input)
            except ToolExecutionError:
                raise
            except TimeoutError:
                is_mutating = spec.has_financial_effect or spec.operation_kind in (
                    OperationKind.WRITE,
                    OperationKind.CANCEL,
                )
                raise ToolTimeoutError(
                    "Превышено время ожидания ответа от финансового провайдера.",
                    safe_reconcile_supported=spec.retry_policy.supports_reconcile if is_mutating else False,
                ) from None
            except Exception:
                raise InternalExecutionError("Ошибка исполнения финансового инструмента.") from None

            output_model, adapter_meta = self._validate_and_sanitize_output(
                spec,
                raw_response,
                privacy_principal=privacy_principal,
                extra_allowed_principals=extra_allowed_principals,
                preserve_masked_output=preserve_masked_output,
            )

            if adapter_meta is not None:
                try:
                    lifecycle_state = normalize_lifecycle_state(adapter_meta.lifecycle_state)
                except ValueError:
                    raise InvalidProviderResponseError("Провайдер не подтвердил статус операции.") from None
                financial_effect_occurred = adapter_meta.financial_effect_occurred
                operation_id = adapter_meta.operation_id or operation_id
                external_id = adapter_meta.external_id
                safe_reconcile_supported = adapter_meta.safe_reconcile_supported or safe_reconcile_supported
                is_partial = adapter_meta.is_partial
                freshness = adapter_meta.freshness
                untrusted_external = adapter_meta.untrusted_external_data
            else:
                lifecycle_state = OperationLifecycleState.COMPLETED
                financial_effect_occurred = spec.has_financial_effect

            if isinstance(output_model, (OrderOutcomeOutput, ReconcileOrderOutput)):
                _validate_order_outcome(output_model, lifecycle_state)
            elif spec.requires_confirmation:
                # Биржевые поручения могут оставаться открытыми или исполненными частично.
                # Для прочих команд домены фиксируют успех только после окончательного ответа.
                status = getattr(output_model, "status", None)
                if isinstance(status, OperationLifecycleState) or (spec.domain == ToolDomain.BANK and status):
                    try:
                        normalized = normalize_lifecycle_state(status)
                    except ValueError:
                        raise InvalidProviderResponseError("Неизвестный статус результата.") from None
                    if normalized != lifecycle_state:
                        raise InvalidProviderResponseError("Статус результата противоречит ответу адаптера.")
                if lifecycle_state == OperationLifecycleState.REJECTED:
                    raise OperationRejectedError("Провайдер отклонил операцию.")
                if lifecycle_state != OperationLifecycleState.COMPLETED and not (
                    spec.operation_kind == OperationKind.CANCEL and lifecycle_state == OperationLifecycleState.CANCELLED
                ):
                    raise UncertainOutcomeError("Окончательный результат операции пока не подтверждён.")

            duration_ms = round((time.monotonic() - started) * 1000.0, 3)
            audit = ToolAuditRecord(
                correlation_id=corr_id,
                tool_id=spec.tool_id,
                domain=spec.domain.value,
                operation_kind=spec.operation_kind.value,
                connection_id=connection.connection_id,
                provider_id=connection.provider_id,
                ok=True,
                lifecycle_state=lifecycle_state,
                financial_effect_occurred=financial_effect_occurred,
                permission_checked=permission_checked,
                confirmation_checked=confirmation_checked,
                external_called=external_called,
                reconcile_supported=safe_reconcile_supported,
                retry_prevented=retry_prevented,
                duration_ms=duration_ms,
                error_code=None,
            )
            self._emit_audit(audit)
            return ToolExecutionResult(
                ok=True,
                tool_id=spec.tool_id,
                domain=spec.domain,
                operation_kind=spec.operation_kind,
                lifecycle_state=lifecycle_state,
                financial_effect_occurred=financial_effect_occurred,
                operation_id=operation_id,
                external_id=external_id,
                connection_id=connection.connection_id,
                provider_id=connection.provider_id,
                safe_reconcile_supported=safe_reconcile_supported,
                requires_user_action=False,
                is_partial=is_partial,
                freshness=freshness,
                data=output_model,
                error=None,
                audit=audit,
                untrusted_external_data=untrusted_external,
            )

        except ToolExecutionError as exc:
            duration_ms = round((time.monotonic() - started) * 1000.0, 3)
            resolved_domain = spec.domain if spec is not None else (
                domain if isinstance(domain, ToolDomain) else ToolDomain.BANK
            )
            resolved_kind = spec.operation_kind if spec is not None else OperationKind.READ
            resolved_tool_id = spec.tool_id if spec is not None else "unknown.tool"

            if isinstance(exc, UncertainOutcomeError):
                lifecycle_state = OperationLifecycleState.UNCERTAIN
                safe_reconcile_supported = exc.safe_reconcile_supported or (
                    spec.retry_policy.supports_reconcile if spec is not None else False
                )
            elif external_called and isinstance(
                exc, (ToolTimeoutError, InvalidProviderResponseError, InternalExecutionError)
            ) and spec is not None and (
                spec.has_financial_effect or spec.operation_kind in (OperationKind.WRITE, OperationKind.CANCEL)
            ):
                lifecycle_state = OperationLifecycleState.UNCERTAIN
                safe_reconcile_supported = spec.retry_policy.supports_reconcile
            elif isinstance(exc, (OperationRejectedError, IdempotencyConflictError, DomainConstraintError)):
                lifecycle_state = OperationLifecycleState.REJECTED
                safe_reconcile_supported = False
            else:
                lifecycle_state = OperationLifecycleState.FAILED
                safe_reconcile_supported = exc.safe_reconcile_supported

            audit = ToolAuditRecord(
                correlation_id=corr_id,
                tool_id=resolved_tool_id,
                domain=resolved_domain.value,
                operation_kind=resolved_kind.value,
                connection_id=connection.connection_id if connection is not None else None,
                provider_id=connection.provider_id if connection is not None else None,
                ok=False,
                lifecycle_state=lifecycle_state,
                financial_effect_occurred=False,
                permission_checked=permission_checked,
                confirmation_checked=confirmation_checked,
                external_called=external_called,
                reconcile_supported=safe_reconcile_supported,
                retry_prevented=retry_prevented,
                duration_ms=duration_ms,
                error_code=exc.code.value,
            )
            self._emit_audit(audit)
            return ToolExecutionResult(
                ok=False,
                tool_id=resolved_tool_id,
                domain=resolved_domain,
                operation_kind=resolved_kind,
                lifecycle_state=lifecycle_state,
                financial_effect_occurred=False,
                operation_id=operation_id,
                external_id=None,
                connection_id=connection.connection_id if connection is not None else None,
                provider_id=connection.provider_id if connection is not None else None,
                safe_reconcile_supported=safe_reconcile_supported,
                requires_user_action=exc.requires_user_action,
                is_partial=False,
                freshness=None,
                data=None,
                error=ToolErrorView.from_exception(exc),
                audit=audit,
                untrusted_external_data=untrusted_external,
            )

    def execute_or_raise(
        self,
        *,
        tool_id: str | None = None,
        domain: ToolDomain | str | None = None,
        name: str | None = None,
        arguments: BaseModel | Mapping[str, Any],
        policy_context: ToolPolicyContext,
        privacy_principal: PrivacyPrincipal | None = None,
        extra_allowed_principals: Sequence[PrivacyPrincipal] = (),
        correlation_id: str | None = None,
    ) -> ToolExecutionResult:
        """Выполняет инструмент и при неуспехе выбрасывает профильный ``ToolExecutionError``."""
        result = self.execute(
            tool_id=tool_id,
            domain=domain,
            name=name,
            arguments=arguments,
            policy_context=policy_context,
            privacy_principal=privacy_principal,
            extra_allowed_principals=extra_allowed_principals,
            correlation_id=correlation_id,
        )
        if not result.ok:
            assert result.error is not None
            raise tool_error_from_code(
                result.error.code,
                result.error.message,
                retryable=result.error.retryable,
                requires_user_action=result.error.requires_user_action,
                safe_reconcile_supported=result.error.safe_reconcile_supported,
                details=result.error.details,
            )
        return result


__all__ = [
    "AdapterCallContext",
    "AdapterRegistry",
    "AdapterResponse",
    "ToolExecutor",
]
