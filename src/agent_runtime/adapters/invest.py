"""Адаптирует инвестиционные и торговые сервисы к единому контракту инструментов."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import hashlib
import json
import secrets
from typing import Any
from uuid import uuid4

from pydantic import BaseModel

from ..invest.http import HttpInvestClient
from ..invest.models import (
    InvestClarification,
    InvestConfirmationError,
    InvestOperation,
    InvestProvenRejectionError,
    InvestReadError,
    InvestRejectedError,
    InvestService,
    InvestTermsChangedError,
    InvestUncertainError,
    TradingAdapter,
    draft_digest,
)
from ..invest.store import InvestStore
from ..shared.models import AnalyticsAccessDenied, format_money, mask_account_number, validate_identifier
from ..tools.capabilities import (
    InvestAdapterCapabilities,
    extract_capability_flags,
    extract_invest_capability_names,
)
from ..tools.connections import (
    ConnectionEnvironment,
    ConnectionStatus,
    TransportKind,
    TrustedConnection,
)
from ..tools.contracts import (
    CancelOrderInput,
    CloseBrokerAccountInput,
    CloseDepositInput,
    CloseSavingsInput,
    CreateOrderInput,
    DesignStrategyInput,
    GetFundingAccountsOutput,
    GetInvestCapabilitiesInput,
    GetInvestFundingAccountsInput,
    GetInvestPortfolioInput,
    GetInvestStrategiesInput,
    GetProductTermsInput,
    GetQuoteInput,
    OpenBrokerAccountInput,
    OpenDepositInput,
    OpenSavingsInput,
    OperationLifecycleState,
    PauseStrategyInput,
    ReconcileInvestOperationInput,
    ReconcileOrderInput,
    SubscribeCatalogStrategyInput,
    ToolDomain,
    UnsubscribeCatalogStrategyInput,
    normalize_lifecycle_state,
)
from ..tools.errors import (
    ConfirmationRequiredError,
    DomainConstraintError,
    InsufficientPermissionsError,
    InvalidProviderResponseError,
    InvalidToolParametersError,
    OperationRejectedError,
    OperationUnsupportedError,
    ProviderUnavailableError,
    ToolExecutionError,
    ToolNotFoundError,
    ToolUnavailableError,
    UncertainOutcomeError,
    sanitize_tool_error_message,
)
from .base import AdapterCallContext, AdapterResponse

_INVEST_READ_PERMS = frozenset({"invest:read"})
_INVEST_ALL_PERMS = frozenset({"invest:read", "invest:write"})
_INVEST_MUTATING_ACTIONS = (
    "open_deposit",
    "close_deposit",
    "open_savings",
    "close_savings",
    "open_broker_account",
    "close_broker_account",
    "subscribe_catalog_strategy",
    "unsubscribe_catalog_strategy",
    "design_strategy",
    "pause_strategy",
    "create_order",
    "cancel_order",
)
_INVEST_CAPABILITY_BY_ACTION = {
    "subscribe_catalog_strategy": "supports_catalog_subscription",
    "unsubscribe_catalog_strategy": "supports_catalog_subscription",
}


def translate_invest_error_to_tool_error(exc: Exception) -> ToolExecutionError:
    """Преобразует доменное инвестиционное исключение в безопасный ``ToolExecutionError``.

    Аргументы:
        exc: Исключение из ``InvestService``, ``TradingAdapter`` или ``InvestStore``.

    Возвращает:
        Типизированный подкласс ``ToolExecutionError``.
    """
    if isinstance(exc, ToolExecutionError):
        return exc
    if isinstance(exc, AnalyticsAccessDenied):
        return InsufficientPermissionsError("Инвестиционный провайдер отклонил доступ к данным.")
    if isinstance(exc, InvestReadError):
        return ProviderUnavailableError(sanitize_tool_error_message(exc))
    if isinstance(exc, InvestUncertainError):
        return UncertainOutcomeError(sanitize_tool_error_message(exc), safe_reconcile_supported=True)
    if isinstance(exc, InvestConfirmationError):
        return ConfirmationRequiredError(sanitize_tool_error_message(exc))
    if isinstance(exc, InvestClarification):
        return InvalidToolParametersError(sanitize_tool_error_message(exc))
    if isinstance(exc, InvestProvenRejectionError):
        details: dict[str, Any] = {"proven_rejection": True}
        if isinstance(exc.evidence, dict):
            for key in (
                "receipt_id",
                "reason_code",
                "expected_returned_amount",
                "deposit_id",
                "savings_id",
                "broker_id",
            ):
                val = exc.evidence.get(key)
                if val is not None:
                    details[key] = str(val)
        return OperationRejectedError(sanitize_tool_error_message(exc), details=details)
    if isinstance(exc, InvestTermsChangedError):
        return OperationRejectedError(sanitize_tool_error_message(exc), details={"terms_changed": True})
    if isinstance(exc, InvestRejectedError):
        return OperationRejectedError(sanitize_tool_error_message(exc))
    if isinstance(exc, ValueError):
        return DomainConstraintError(sanitize_tool_error_message(exc))
    return ProviderUnavailableError(sanitize_tool_error_message(exc))


def translate_tool_error_to_invest_error(
    error: ToolExecutionError,
    *,
    is_read: bool = True,
) -> Exception:
    """Преобразует ``ToolExecutionError`` обратно в доменное инвестиционное исключение."""
    msg = error.safe_message
    if isinstance(error, UncertainOutcomeError) or error.code.value == "tool_timeout":
        return InvestReadError(msg) if is_read else InvestUncertainError(msg)
    if isinstance(error, ConfirmationRequiredError) or error.code.value == "confirmation_required":
        return InvestConfirmationError(msg)
    if isinstance(error, InvalidToolParametersError):
        return InvestClarification(msg)
    if isinstance(
        error,
        (
            OperationRejectedError,
            DomainConstraintError,
            InsufficientPermissionsError,
            OperationUnsupportedError,
        ),
    ) or error.code.value in ("confirmation_expired", "privacy_consent_required", "connection_disabled"):
        if isinstance(error.details, dict) and error.details.get("proven_rejection"):
            evidence = {k: v for k, v in error.details.items() if k != "proven_rejection"}
            return InvestProvenRejectionError(evidence)
        if isinstance(error.details, dict) and error.details.get("terms_changed"):
            return InvestTermsChangedError(msg)
        return InvestRejectedError(msg)
    if not is_read and error.code.value in ("provider_unavailable", "tool_unavailable"):
        return InvestUncertainError(msg)
    return InvestReadError(msg)


def _default_capabilities(
    service: InvestService | None,
    trading: TradingAdapter | None,
    store: InvestStore | None,
    *,
    close_broker_supported: bool = False,
) -> InvestAdapterCapabilities:
    """Формирует точную карту возможностей на основе подключённых провайдеров."""
    has_service = service is not None
    has_trading = trading is not None
    has_store = store is not None
    has_read_receipt = has_service and callable(getattr(service, "read_receipt", None))
    instruments = tuple(getattr(trading, "supported_instruments", ())) if trading is not None else ()
    return InvestAdapterCapabilities(
        supports_portfolio=has_service,
        supports_product_terms=has_service,
        supports_funding_accounts=has_service,
        supports_strategies=has_service,
        supports_catalog_subscription=has_service,
        supports_design_strategy=has_store,
        supports_pause_strategy=has_store,
        supports_open_deposit=has_service,
        supports_close_deposit=has_service,
        supports_open_savings=has_service,
        supports_close_savings=has_service,
        supports_open_broker_account=has_service,
        supports_close_broker_account=bool(has_service and close_broker_supported),
        supports_quote=has_trading,
        supports_create_order=has_trading,
        supports_cancel_order=has_trading,
        supports_reconcile_order=has_trading,
        supports_reconcile_operation=has_service,
        supports_read_receipt=has_read_receipt,
        supports_idempotent_operations=has_service or has_trading,
        supports_signed_receipts=has_service,
        supports_market_orders=False,
        supports_sell_orders=False,
        supported_instruments=instruments,
        read_only=False,
    )


def _derive_connection_id(
    explicit: str | None,
    service: InvestService | None,
    trading: TradingAdapter | None,
    provider_id: str,
) -> str:
    """Определяет устойчивый ``connection_id`` для составного инвестиционного адаптера."""
    if explicit is not None:
        return validate_identifier(explicit, field_name="connection_id")
    if service is not None:
        return validate_identifier(service.connection_id, field_name="connection_id")
    if trading is not None:
        return validate_identifier(trading.connection_id, field_name="connection_id")
    digest = hashlib.sha256(provider_id.encode("utf-8")).hexdigest()[:16]
    return f"invest-local:{digest}"


def _build_remote_operation(
    *,
    client_id: str,
    operation_id: str,
    action: str,
    connection_id: str,
    details: dict[str, Any],
    nonce: str | None = None,
    thread_id: str | None = None,
    expires_at: datetime | None = None,
    sent_at: datetime | None = None,
    status: str = "sending",
) -> InvestOperation:
    """Собирает ``InvestOperation`` для передачи в ``InvestService`` или ``TradingAdapter``."""
    now = datetime.now(UTC)
    effective_sent = sent_at or now
    effective_expires = expires_at or (now + timedelta(minutes=5))
    op = InvestOperation(
        operation_id=operation_id,
        thread_id=thread_id or operation_id,
        client_id=client_id,
        action=action,
        connection_id=connection_id,
        draft_hash="",
        prepared_at=now,
        expires_at=effective_expires,
        details=details,
        status=status,  # type: ignore[arg-type]
        nonce=nonce or secrets.token_urlsafe(24),
        sent_at=effective_sent,
    )
    return InvestOperation(
        operation_id=op.operation_id,
        thread_id=op.thread_id,
        client_id=op.client_id,
        action=op.action,
        connection_id=op.connection_id,
        draft_hash=draft_digest(op),
        prepared_at=op.prepared_at,
        expires_at=op.expires_at,
        details=op.details,
        status=op.status,
        nonce=op.nonce,
        sent_at=op.sent_at,
    )


class InvestProviderAdapter:
    """Адаптирует ``InvestService``, опциональный ``TradingAdapter`` и ``InvestStore``."""

    def __init__(
        self,
        *,
        service: InvestService | None = None,
        trading: TradingAdapter | None = None,
        store: InvestStore | None = None,
        provider_id: str = "invest-provider",
        connection_id: str | None = None,
        environment: ConnectionEnvironment = ConnectionEnvironment.REAL,
        transport: TransportKind | None = None,
        capabilities: InvestAdapterCapabilities | None = None,
        supported_currencies: Iterable[str] = ("RUB",),
    ) -> None:
        """Инициализирует составной адаптер инвестиционного и торгового контуров."""
        if service is None and trading is None and store is None:
            raise ValueError("Для InvestProviderAdapter необходим хотя бы один сервис, торговый адаптер или хранилище.")
        self._service = service
        self._trading = trading
        self._store = store
        self._provider_id = validate_identifier(provider_id, field_name="provider_id")
        self._connection_id = _derive_connection_id(connection_id, service, trading, self._provider_id)
        self._environment = (
            environment if isinstance(environment, ConnectionEnvironment) else ConnectionEnvironment(environment)
        )
        if transport is not None:
            self._transport = transport
        elif isinstance(service, HttpInvestClient) or service is not None:
            self._transport = TransportKind.HTTP_MTLS
        elif trading is not None:
            self._transport = TransportKind.PAPER_ENGINE
        else:
            self._transport = TransportKind.LOCAL_SQLITE
        self._capabilities = (
            capabilities if capabilities is not None else _default_capabilities(service, trading, store)
        )
        self._supported_currencies = frozenset(supported_currencies)

    @property
    def provider_id(self) -> str:
        """Возвращает устойчивый идентификатор инвестиционного провайдера."""
        return self._provider_id

    @property
    def connection_id(self) -> str:
        """Возвращает устойчивый идентификатор подключения."""
        return self._connection_id

    @property
    def domain(self) -> ToolDomain:
        """Возвращает домен инвестиционных операций."""
        return ToolDomain.INVEST

    @property
    def environment(self) -> ConnectionEnvironment:
        """Возвращает среду подключения провайдера."""
        return self._environment

    @property
    def transport(self) -> TransportKind:
        """Возвращает вид транспорта подключения."""
        return self._transport

    @property
    def capabilities(self) -> InvestAdapterCapabilities:
        """Возвращает карту поддерживаемых инвестиционных возможностей."""
        return self._capabilities

    @property
    def service(self) -> InvestService | None:
        """Возвращает базовый инвестиционный сервис или ``None``."""
        return self._service

    @property
    def trading(self) -> TradingAdapter | None:
        """Возвращает торговый адаптер или ``None``."""
        return self._trading

    def build_trusted_connection(
        self,
        *,
        owner_client_id: str,
        read_only: bool = False,
        status: ConnectionStatus = ConnectionStatus.ACTIVE,
        safe_label: str = "",
        permissions: Iterable[str] | None = None,
        limits: dict[str, Decimal] | None = None,
    ) -> TrustedConnection:
        """Строит доверенное подключение ``TrustedConnection`` с точной картой capabilities."""
        effective_ro = bool(read_only or self._capabilities.read_only)
        effective_perms = (
            frozenset(permissions)
            if permissions is not None
            else (_INVEST_READ_PERMS if effective_ro else _INVEST_ALL_PERMS)
        )
        return TrustedConnection(
            owner_client_id=owner_client_id,
            connection_id=self._connection_id,
            provider_id=self._provider_id,
            domain=ToolDomain.INVEST,
            environment=self._environment,
            transport=self._transport,
            capabilities=frozenset(extract_invest_capability_names(self._capabilities)),
            domain_capabilities=self._capabilities,
            permissions=effective_perms,
            read_only=effective_ro,
            status=status,
            supported_currencies=self._supported_currencies,
            supported_asset_types=frozenset({"deposit", "savings", "broker_account", "equity", "bond", "etf"}),
            limits=dict(limits or {}),
            safe_label=safe_label,
        )

    def execute(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        """Выполняет инвестиционную или торговую операцию с проверкой ``InvestAdapterCapabilities``."""
        if context.connection_id != self._connection_id:
            raise OperationRejectedError("Контекст вызова относится к другому инвестиционному подключению.")
        caps = self._capabilities
        tool_name = context.tool_name

        try:
            if tool_name == "capabilities":
                return self._exec_capabilities(payload, caps)
            if tool_name == "portfolio":
                return self._exec_portfolio(context, payload, caps)
            if tool_name == "product_terms":
                return self._exec_product_terms(payload, caps)
            if tool_name == "funding_accounts":
                return self._exec_funding_accounts(context, payload, caps)
            if tool_name == "strategies":
                return self._exec_strategies(payload, caps)
            if tool_name == "open_deposit":
                return self._exec_open_deposit(context, payload, caps)
            if tool_name == "close_deposit":
                return self._exec_close_deposit(context, payload, caps)
            if tool_name == "open_savings":
                return self._exec_open_savings(context, payload, caps)
            if tool_name == "close_savings":
                return self._exec_close_savings(context, payload, caps)
            if tool_name == "open_broker_account":
                return self._exec_open_broker_account(context, payload, caps)
            if tool_name == "close_broker_account":
                return self._exec_close_broker_account(payload, caps)
            if tool_name == "subscribe_catalog_strategy":
                return self._exec_subscribe_catalog_strategy(context, payload, caps)
            if tool_name == "unsubscribe_catalog_strategy":
                return self._exec_unsubscribe_catalog_strategy(context, payload, caps)
            if tool_name == "design_strategy":
                return self._exec_design_strategy(context, payload, caps)
            if tool_name == "pause_strategy":
                return self._exec_pause_strategy(context, payload, caps)
            if tool_name == "quote":
                return self._exec_quote(context, payload, caps)
            if tool_name == "create_order":
                return self._exec_create_order(context, payload, caps)
            if tool_name == "cancel_order":
                return self._exec_cancel_order(context, payload, caps)
            if tool_name == "reconcile_order":
                return self._exec_reconcile_order(context, payload, caps)
            if tool_name == "reconcile_operation":
                return self._exec_reconcile_operation(context, payload, caps)
        except ToolExecutionError:
            raise
        except (
            InvestReadError,
            InvestRejectedError,
            InvestConfirmationError,
            InvestUncertainError,
            InvestClarification,
            AnalyticsAccessDenied,
            ValueError,
        ) as exc:
            raise translate_invest_error_to_tool_error(exc) from None

        raise ToolNotFoundError(f"Инвестиционный адаптер не поддерживает инструмент '{tool_name}'.")

    def _require_service(self, flag_name: str, message: str) -> InvestService:
        """Проверяет доступность ``InvestService`` и включение целевой возможности."""
        if not bool(getattr(self._capabilities, flag_name, False)):
            raise OperationUnsupportedError(message)
        if self._service is None:
            raise OperationUnsupportedError(message)
        return self._service

    def _require_trading(self, flag_name: str, message: str) -> TradingAdapter:
        """Проверяет доступность ``TradingAdapter`` и включение целевой торговой возможности."""
        if not bool(getattr(self._capabilities, flag_name, False)):
            raise OperationUnsupportedError(message)
        if self._trading is None:
            raise OperationUnsupportedError(message)
        return self._trading

    def _exec_capabilities(self, payload: BaseModel, caps: InvestAdapterCapabilities) -> AdapterResponse:
        """Возвращает карту возможностей инвестиционного подключения без хардкода симуляции."""
        assert isinstance(payload, GetInvestCapabilitiesInput)
        flags = extract_capability_flags(caps, domain="invest")
        supported_actions = tuple(
            action
            for action in _INVEST_MUTATING_ACTIONS
            if bool(getattr(caps, _INVEST_CAPABILITY_BY_ACTION.get(action, f"supports_{action}"), False))
        )
        return AdapterResponse(
            data={
                "capabilities": flags,
                "supported_instruments": tuple(caps.supported_instruments),
                "read_only": bool(caps.read_only),
                "actions": supported_actions,
                "environment": self._environment.value,
                "provider_id": self._provider_id,
                "connection_id": self._connection_id,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            untrusted_external_data=False,
        )

    def _exec_portfolio(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Читает инвестиционный портфель владельца и маскирует номера счетов."""
        assert isinstance(payload, GetInvestPortfolioInput)
        service = self._require_service(
            "supports_portfolio",
            "Подключённый провайдер не поддерживает чтение инвестиционного портфеля.",
        )
        raw = service.get_portfolio(context.caller_client_id)
        if not isinstance(raw, dict):
            raise InvalidProviderResponseError("Провайдер вернул некорректный формат портфеля.")
        normalized: dict[str, Any] = {}
        for section in ("deposits", "savings_accounts", "broker_accounts"):
            rows = raw.get(section, [])
            if not isinstance(rows, list):
                raise InvalidProviderResponseError("Провайдер вернул повреждённый раздел портфеля.")
            cleaned_rows: list[dict[str, Any]] = []
            for row in rows:
                if not isinstance(row, dict):
                    raise InvalidProviderResponseError("Провайдер вернул некорректную запись продукта.")
                if row.get("client_id") != context.caller_client_id:
                    raise InvalidProviderResponseError("Провайдер вернул продукт другого клиента.")
                cleaned = dict(row)
                cleaned["account_number"] = mask_account_number(cleaned.get("account_number"))
                cleaned_rows.append(cleaned)
            normalized[section] = cleaned_rows
        if isinstance(raw.get("positions"), list):
            normalized["positions"] = list(raw["positions"])
        else:
            normalized["positions"] = []
        return AdapterResponse(data=normalized, freshness="live")

    def _exec_product_terms(self, payload: BaseModel, caps: InvestAdapterCapabilities) -> AdapterResponse:
        """Читает ставки и сроки инвестиционных продуктов."""
        assert isinstance(payload, GetProductTermsInput)
        service = self._require_service(
            "supports_product_terms",
            "Подключённый провайдер не поддерживает чтение условий продуктов.",
        )
        terms = service.get_product_terms()
        if not isinstance(terms, dict):
            raise InvalidProviderResponseError("Провайдер вернул некорректный формат условий продуктов.")
        return AdapterResponse(data=dict(terms), freshness="live")

    def _exec_funding_accounts(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Читает доступные банковские счета для инвестиционных операций."""
        assert isinstance(payload, GetInvestFundingAccountsInput)
        service = self._require_service(
            "supports_funding_accounts",
            "Подключённый провайдер не поддерживает чтение счетов финансирования.",
        )
        rows = service.get_funding_accounts(context.caller_client_id)
        if not isinstance(rows, list):
            raise InvalidProviderResponseError("Провайдер вернул некорректный список счетов финансирования.")
        cleaned: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                raise InvalidProviderResponseError("Провайдер вернул некорректный список счетов финансирования.")
            if row.get("client_id") != context.caller_client_id:
                continue
            item = dict(row)
            item["account_number"] = mask_account_number(item.get("account_number"))
            if item.get("currency") is None:
                item["currency"] = "RUB"
            cleaned.append(item)
        GetFundingAccountsOutput.model_validate({"accounts": cleaned})
        return AdapterResponse(data={"accounts": cleaned}, freshness="live")

    def _exec_strategies(self, payload: BaseModel, caps: InvestAdapterCapabilities) -> AdapterResponse:
        """Читает каталог стратегий подключённого провайдера."""
        assert isinstance(payload, GetInvestStrategiesInput)
        service = self._require_service(
            "supports_strategies",
            "Подключённый провайдер не поддерживает каталог стратегий.",
        )
        rows = service.get_strategies()
        if not isinstance(rows, list):
            raise InvalidProviderResponseError("Провайдер вернул некорректный каталог стратегий.")
        return AdapterResponse(data={"strategies": list(rows)}, freshness="live")

    def _exec_open_deposit(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Открывает срочный вклад через ``InvestService.execute``."""
        assert isinstance(payload, OpenDepositInput)
        service = self._require_service(
            "supports_open_deposit",
            "Подключённый провайдер не поддерживает открытие вклада.",
        )
        op = _build_remote_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action="open_deposit",
            connection_id=service.connection_id,
            nonce=payload.nonce,
            thread_id=payload.thread_id,
            expires_at=payload.expires_at,
            sent_at=payload.sent_at,
            details={
                "request": {
                    "initial_amount": format_money(payload.initial_amount),
                    "from_bank_account_id": payload.from_bank_account_id,
                    "term_months": payload.term_months,
                    "expected_rate": format_money(payload.expected_rate),
                }
            },
        )
        outcome = service.execute(op)
        return AdapterResponse(
            data={
                "deposit_id": outcome["deposit_id"],
                "from_bank_account_id": outcome.get("from_bank_account_id"),
                "amount": outcome.get("amount"),
                "rate": outcome.get("rate"),
                "term_months": outcome.get("term_months"),
                "account_number": (
                    mask_account_number(outcome["account_number"]) if outcome.get("account_number") else None
                ),
                "receipt_id": outcome.get("receipt_id"),
                "status": OperationLifecycleState.COMPLETED,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=True,
            operation_id=payload.operation_id,
            external_id=str(outcome["deposit_id"]),
            safe_reconcile_supported=bool(caps.supports_reconcile_operation),
        )

    def _exec_close_deposit(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Закрывает вклад через ``InvestService.execute``."""
        assert isinstance(payload, CloseDepositInput)
        service = self._require_service(
            "supports_close_deposit",
            "Подключённый провайдер не поддерживает закрытие вклада.",
        )
        op = _build_remote_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action="close_deposit",
            connection_id=service.connection_id,
            nonce=payload.nonce,
            thread_id=payload.thread_id,
            expires_at=payload.expires_at,
            sent_at=payload.sent_at,
            details={
                "product_id": payload.product_id,
                "request": {
                    "to_bank_account_id": payload.to_bank_account_id,
                    "expected_returned_amount": format_money(payload.expected_returned_amount),
                },
            },
        )
        outcome = service.execute(op)
        return AdapterResponse(
            data={
                "deposit_id": outcome["deposit_id"],
                "to_bank_account_id": outcome.get("to_bank_account_id"),
                "returned_amount": outcome.get("returned_amount"),
                "receipt_id": outcome.get("receipt_id"),
                "status": OperationLifecycleState.COMPLETED,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=True,
            operation_id=payload.operation_id,
            external_id=str(outcome["deposit_id"]),
            safe_reconcile_supported=bool(caps.supports_reconcile_operation),
        )

    def _exec_open_savings(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Открывает накопительный счёт через ``InvestService.execute``."""
        assert isinstance(payload, OpenSavingsInput)
        service = self._require_service(
            "supports_open_savings",
            "Подключённый провайдер не поддерживает открытие накопительного счёта.",
        )
        op = _build_remote_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action="open_savings",
            connection_id=service.connection_id,
            nonce=payload.nonce,
            thread_id=payload.thread_id,
            expires_at=payload.expires_at,
            sent_at=payload.sent_at,
            details={
                "request": {
                    "initial_amount": format_money(payload.initial_amount),
                    "from_bank_account_id": payload.from_bank_account_id,
                    "expected_rate": format_money(payload.expected_rate),
                }
            },
        )
        outcome = service.execute(op)
        return AdapterResponse(
            data={
                "savings_id": outcome["savings_id"],
                "from_bank_account_id": outcome.get("from_bank_account_id"),
                "amount": outcome.get("amount"),
                "rate": outcome.get("rate"),
                "account_number": (
                    mask_account_number(outcome["account_number"]) if outcome.get("account_number") else None
                ),
                "receipt_id": outcome.get("receipt_id"),
                "status": OperationLifecycleState.COMPLETED,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=True,
            operation_id=payload.operation_id,
            external_id=str(outcome["savings_id"]),
            safe_reconcile_supported=bool(caps.supports_reconcile_operation),
        )

    def _exec_close_savings(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Закрывает накопительный счёт через ``InvestService.execute``."""
        assert isinstance(payload, CloseSavingsInput)
        service = self._require_service(
            "supports_close_savings",
            "Подключённый провайдер не поддерживает закрытие накопительного счёта.",
        )
        op = _build_remote_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action="close_savings",
            connection_id=service.connection_id,
            nonce=payload.nonce,
            thread_id=payload.thread_id,
            expires_at=payload.expires_at,
            sent_at=payload.sent_at,
            details={
                "product_id": payload.product_id,
                "request": {
                    "to_bank_account_id": payload.to_bank_account_id,
                    "expected_returned_amount": format_money(payload.expected_returned_amount),
                },
            },
        )
        outcome = service.execute(op)
        return AdapterResponse(
            data={
                "savings_id": outcome["savings_id"],
                "to_bank_account_id": outcome.get("to_bank_account_id"),
                "returned_amount": outcome.get("returned_amount"),
                "receipt_id": outcome.get("receipt_id"),
                "status": OperationLifecycleState.COMPLETED,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=True,
            operation_id=payload.operation_id,
            external_id=str(outcome["savings_id"]),
            safe_reconcile_supported=bool(caps.supports_reconcile_operation),
        )

    def _exec_open_broker_account(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Открывает брокерский счёт через ``InvestService.execute``."""
        assert isinstance(payload, OpenBrokerAccountInput)
        service = self._require_service(
            "supports_open_broker_account",
            "Подключённый провайдер не поддерживает открытие брокерского счёта.",
        )
        op = _build_remote_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action="open_broker_account",
            connection_id=service.connection_id,
            nonce=payload.nonce,
            thread_id=payload.thread_id,
            expires_at=payload.expires_at,
            sent_at=payload.sent_at,
            details={
                "request": {
                    "initial_amount": format_money(payload.initial_amount),
                    "from_bank_account_id": payload.from_bank_account_id,
                }
            },
        )
        outcome = service.execute(op)
        return AdapterResponse(
            data={
                "broker_id": outcome["broker_id"],
                "from_bank_account_id": outcome.get("from_bank_account_id"),
                "amount": outcome.get("amount"),
                "account_number": (
                    mask_account_number(outcome["account_number"]) if outcome.get("account_number") else None
                ),
                "receipt_id": outcome.get("receipt_id"),
                "status": OperationLifecycleState.COMPLETED,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=True,
            operation_id=payload.operation_id,
            external_id=str(outcome["broker_id"]),
            safe_reconcile_supported=bool(caps.supports_reconcile_operation),
        )

    def _exec_close_broker_account(self, payload: BaseModel, caps: InvestAdapterCapabilities) -> AdapterResponse:
        """Отклоняет или исполняет закрытие брокерского счёта строго по ``InvestAdapterCapabilities``."""
        assert isinstance(payload, CloseBrokerAccountInput)
        if not caps.supports_close_broker_account:
            raise OperationUnsupportedError(
                "Подключённый инвестиционный провайдер не поддерживает закрытие брокерского счёта."
            )
        if self._service is None:
            raise OperationUnsupportedError("Подключённый провайдер не поддерживает закрытие брокерского счёта.")
        executor = getattr(self._service, "close_broker_account", None)
        if not callable(executor):
            raise OperationUnsupportedError(
                "Подключённый инвестиционный провайдер не реализует закрытие брокерского счёта."
            )
        outcome = executor(
            client_id=payload.client_id,
            broker_account_id=payload.broker_account_id,
            to_bank_account_id=payload.to_bank_account_id,
            operation_id=payload.operation_id,
            expected_returned_amount=payload.expected_returned_amount,
        )
        if normalize_lifecycle_state(outcome.get("status")) != OperationLifecycleState.COMPLETED:
            raise UncertainOutcomeError("Закрытие брокерского счёта не подтверждено.")
        return AdapterResponse(
            data={
                "broker_id": str(outcome.get("broker_id", payload.broker_account_id)),
                "status": normalize_lifecycle_state(outcome.get("status", "completed")),
                "receipt_id": outcome.get("receipt_id"),
                "returned_amount": outcome.get("returned_amount"),
                "to_bank_account_id": outcome.get("to_bank_account_id"),
            },
            lifecycle_state=normalize_lifecycle_state(outcome.get("status", "completed")),
            financial_effect_occurred=True,
            operation_id=payload.operation_id,
            external_id=str(outcome.get("broker_id", payload.broker_account_id)),
            safe_reconcile_supported=bool(caps.supports_reconcile_operation),
        )

    def _exec_subscribe_catalog_strategy(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Подписывает брокерский счёт на каталожную стратегию через ``InvestService.execute``."""
        assert isinstance(payload, SubscribeCatalogStrategyInput)
        service = self._require_service(
            "supports_catalog_subscription",
            "Подключённый провайдер не поддерживает подписку на каталожные стратегии.",
        )
        op = _build_remote_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action="subscribe_catalog_strategy",
            connection_id=service.connection_id,
            nonce=payload.nonce,
            thread_id=payload.thread_id,
            expires_at=payload.expires_at,
            sent_at=payload.sent_at,
            details={
                "broker_account_id": payload.broker_account_id,
                "request": {
                    "strategy_id": payload.strategy_id,
                    "previous_strategy_id": payload.previous_strategy_id,
                    "expected_strategy_terms": dict(payload.expected_strategy_terms),
                },
            },
        )
        outcome = service.execute(op)
        broker_id = str(outcome.get("broker_id", payload.broker_account_id))
        return AdapterResponse(
            data={
                "broker_id": broker_id,
                "strategy_id": outcome.get("strategy_id"),
                "previous_strategy_id": outcome.get("previous_strategy_id"),
                "strategy_terms": outcome.get("strategy_terms"),
                "receipt_id": outcome.get("receipt_id"),
                "status": OperationLifecycleState.COMPLETED,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=False,
            operation_id=payload.operation_id,
            external_id=broker_id,
            safe_reconcile_supported=bool(caps.supports_reconcile_operation),
        )

    def _exec_unsubscribe_catalog_strategy(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Отписывает брокерский счёт от каталожной стратегии через ``InvestService.execute``."""
        assert isinstance(payload, UnsubscribeCatalogStrategyInput)
        service = self._require_service(
            "supports_catalog_subscription",
            "Подключённый провайдер не поддерживает отписку от каталожных стратегий.",
        )
        op = _build_remote_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action="unsubscribe_catalog_strategy",
            connection_id=service.connection_id,
            nonce=payload.nonce,
            thread_id=payload.thread_id,
            expires_at=payload.expires_at,
            sent_at=payload.sent_at,
            details={
                "broker_account_id": payload.broker_account_id,
                "request": {"previous_strategy_id": payload.previous_strategy_id},
            },
        )
        outcome = service.execute(op)
        broker_id = str(outcome.get("broker_id", payload.broker_account_id))
        return AdapterResponse(
            data={
                "broker_id": broker_id,
                "strategy_id": outcome.get("strategy_id"),
                "previous_strategy_id": outcome.get("previous_strategy_id"),
                "receipt_id": outcome.get("receipt_id"),
                "status": OperationLifecycleState.COMPLETED,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=False,
            operation_id=payload.operation_id,
            external_id=broker_id,
            safe_reconcile_supported=bool(caps.supports_reconcile_operation),
        )

    def _exec_design_strategy(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Формирует и сохраняет версию инвестиционной стратегии в ``InvestStore``."""
        assert isinstance(payload, DesignStrategyInput)
        if not caps.supports_design_strategy:
            raise OperationUnsupportedError("Адаптер не поддерживает проектирование пользовательских стратегий.")
        if self._store is None:
            raise ToolUnavailableError("Локальное хранилище стратегий не настроено для этого подключения.")

        instruments = tuple(sorted({item.upper() for item in payload.instruments}))
        if caps.supported_instruments and not set(instruments).issubset(caps.supported_instruments):
            raise DomainConstraintError("Выбранные инструменты отсутствуют в списке поддерживаемых инструментов.")

        if self._service is not None and caps.supports_portfolio:
            portfolio = self._service.get_portfolio(context.caller_client_id)
            brokers = portfolio.get("broker_accounts", [])
            if not any(
                item.get("id") == payload.broker_account_id and item.get("status") == "active"
                for item in brokers
            ):
                raise OperationRejectedError("Активный брокерский счёт владельца не найден.")

        risk_fraction = {"low": Decimal("0.25"), "medium": Decimal("0.70"), "high": Decimal("1.00")}
        max_order_amount = (payload.budget * risk_fraction[payload.risk]).quantize(Decimal("0.01"))
        if max_order_amount <= Decimal("0.00"):
            raise DomainConstraintError("Бюджет стратегии слишком мал для расчёта максимальной заявки.")

        now = context.now or datetime.now(UTC)
        strategy_id = payload.strategy_id or str(uuid4())
        horizon_ends_at = (now + timedelta(days=30 * payload.horizon_months)).isoformat()

        with self._store.transaction() as db:
            previous = self._store.strategy(context.caller_client_id, strategy_id)
            if previous is not None and previous["broker_account_id"] != payload.broker_account_id:
                raise OperationRejectedError("Для другого брокерского счёта необходимо создать отдельную стратегию.")
            next_version = int(previous["version"]) + 1 if previous is not None else 1
            if previous is not None:
                db.execute(
                    "UPDATE invest_strategy_versions SET status='superseded' "
                    "WHERE client_id=? AND strategy_id=? AND version=?",
                    (context.caller_client_id, strategy_id, previous["version"]),
                )
            details = {
                "strategy_id": strategy_id,
                "version": next_version,
                "goal": payload.goal,
                "horizon_months": payload.horizon_months,
                "liquidity": payload.liquidity,
                "instruments": list(instruments),
                "budget": format_money(payload.budget),
                "risk": payload.risk,
                "broker_account_id": payload.broker_account_id,
                "broker_connection_id": self._connection_id,
                "horizon_ends_at": horizon_ends_at,
                "rules": {
                    "max_order_amount": format_money(max_order_amount),
                    "side": "buy",
                    "order_type": "limit",
                    "require_approval": True,
                },
                "stop_conditions": ["paused", "expired_horizon", "insufficient_budget", "unavailable_quote"],
            }
            cipher = getattr(self._store, "_state_cipher", None)
            encoded = json.dumps(details, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            if cipher is not None:
                encoded = cipher.encrypt_text(
                    encoded,
                    table="invest_strategy_versions",
                    row_key=f"{strategy_id}:{next_version}",
                    client_id=context.caller_client_id,
                )
            db.execute(
                "INSERT INTO invest_strategy_versions VALUES (?, ?, ?, 'active', ?)",
                (context.caller_client_id, strategy_id, next_version, encoded),
            )

        return AdapterResponse(
            data={
                "strategy_id": strategy_id,
                "version": next_version,
                "status": "active",
                "broker_account_id": payload.broker_account_id,
                "max_order_amount": max_order_amount,
                "instruments": instruments,
                "horizon_ends_at": horizon_ends_at,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=False,
            external_id=strategy_id,
            untrusted_external_data=False,
        )

    def _exec_pause_strategy(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Немедленно приостанавливает активную стратегию владельца без дополнительного подтверждения."""
        assert isinstance(payload, PauseStrategyInput)
        if not caps.supports_pause_strategy:
            raise OperationUnsupportedError("Адаптер не поддерживает приостановку пользовательских стратегий.")
        if self._store is None:
            raise ToolUnavailableError("Локальное хранилище стратегий не настроено для этого подключения.")
        strategy = self._store.pause_strategy(context.caller_client_id, payload.strategy_id)
        if strategy is None:
            raise OperationRejectedError("Стратегия указанного владельца не найдена.")
        return AdapterResponse(
            data={
                "strategy_id": strategy["strategy_id"],
                "status": str(strategy.get("status", "paused")),
                "version": strategy.get("version"),
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=False,
            external_id=str(strategy["strategy_id"]),
            untrusted_external_data=False,
        )

    def _exec_quote(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Запрашивает текущую котировку инструмента через ``TradingAdapter``."""
        assert isinstance(payload, GetQuoteInput)
        trading = self._require_trading("supports_quote", "Подключённый адаптер не поддерживает получение котировок.")
        now = payload.now or context.now or datetime.now(UTC)
        quote = trading.quote(payload.instrument.upper(), now=now)
        return AdapterResponse(
            data={
                "instrument": quote.instrument,
                "price": quote.price,
                "currency": "RUB",
                "lot_size": quote.lot_size,
                "quoted_at": quote.quoted_at,
                "expires_at": quote.expires_at,
            },
            freshness="live",
        )

    def _exec_create_order(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Проверяет торговые возможности и размещает заявку через ``TradingAdapter``."""
        assert isinstance(payload, CreateOrderInput)
        trading = self._require_trading(
            "supports_create_order",
            "Подключённый адаптер не поддерживает выставление торговых заявок.",
        )
        if payload.side == "sell" and not caps.supports_sell_orders:
            raise OperationUnsupportedError("Подключённый торговый адаптер не поддерживает заявки на продажу.")
        if payload.order_type == "market" and not caps.supports_market_orders:
            raise OperationUnsupportedError("Подключённый торговый адаптер не поддерживает рыночные заявки.")
        instrument = payload.instrument.upper()
        if caps.supported_instruments and instrument not in caps.supported_instruments:
            raise OperationUnsupportedError("Торговый инструмент не поддерживается подключённым адаптером.")

        op = _build_remote_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action="create_order",
            connection_id=trading.connection_id,
            thread_id=payload.thread_id,
            expires_at=payload.expires_at,
            sent_at=context.now,
            details={
                "strategy_id": payload.strategy_id,
                "version": payload.version,
                "instrument": instrument,
                "broker_account_id": payload.broker_account_id,
                "quantity": payload.quantity,
                "side": payload.side,
                "order_type": payload.order_type,
                "lot_size": payload.lot_size,
                "limit_price": format_money(payload.limit_price),
                "cost": format_money(payload.cost),
                "quoted_at": payload.quoted_at.isoformat(),
                "quote_expires_at": payload.quote_expires_at.isoformat(),
            },
        )
        result = trading.place_order(op)
        return AdapterResponse(
            data={
                "order_id": result.order_id,
                "status": normalize_lifecycle_state(result.status),
                "order_status": result.status,
                "filled_quantity": result.filled_quantity,
                "remaining_quantity": getattr(result, "remaining_quantity", None),
                "executed_amount": result.executed_amount,
                "reserved_amount": getattr(result, "reserved_amount", None),
                "reason": getattr(result, "reason", None) or None,
                "currency": payload.currency,
            },
            lifecycle_state=normalize_lifecycle_state(result.status),
            financial_effect_occurred=result.status != "rejected",
            operation_id=payload.operation_id,
            external_id=result.order_id,
            safe_reconcile_supported=bool(caps.supports_reconcile_order),
        )

    def _exec_cancel_order(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Отменяет остаток торговой заявки через ``TradingAdapter``."""
        assert isinstance(payload, CancelOrderInput)
        trading = self._require_trading(
            "supports_cancel_order",
            "Подключённый адаптер не поддерживает отмену торговых заявок.",
        )
        op = _build_remote_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action="cancel_order",
            connection_id=trading.connection_id,
            thread_id=payload.thread_id,
            expires_at=payload.expires_at,
            sent_at=context.now,
            details={
                "order_id": payload.order_id,
                "status": payload.expected_status,
                "filled_quantity": payload.filled_quantity,
            },
        )
        result = trading.cancel(op)
        return AdapterResponse(
            data={
                "order_id": result.order_id,
                "status": normalize_lifecycle_state(result.status),
                "order_status": result.status,
                "filled_quantity": result.filled_quantity,
                "remaining_quantity": getattr(result, "remaining_quantity", None),
                "executed_amount": result.executed_amount,
                "reserved_amount": getattr(result, "reserved_amount", None),
                "reason": getattr(result, "reason", None) or None,
                "currency": "RUB",
            },
            lifecycle_state=normalize_lifecycle_state(result.status),
            financial_effect_occurred=True,
            operation_id=payload.operation_id,
            external_id=result.order_id,
            safe_reconcile_supported=bool(caps.supports_reconcile_order),
        )

    def _exec_reconcile_order(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Сверяет подтверждённое состояние торгового поручения без побочных эффектов."""
        assert isinstance(payload, ReconcileOrderInput)
        trading = self._require_trading(
            "supports_reconcile_order",
            "Подключённый адаптер не поддерживает сверку торговых заявок.",
        )
        result = trading.reconcile(payload.order_id, client_id=context.caller_client_id)
        if result is None:
            return AdapterResponse(
                data={
                    "found": False,
                    "order_id": payload.order_id,
                    "status": None,
                    "filled_quantity": None,
                    "executed_amount": None,
                    "currency": "RUB",
                },
                lifecycle_state=OperationLifecycleState.UNCERTAIN,
                operation_id=payload.order_id,
                safe_reconcile_supported=True,
                freshness="live",
            )
        state = normalize_lifecycle_state(result.status)
        return AdapterResponse(
            data={
                "found": True,
                "order_id": result.order_id,
                "status": state,
                "order_status": result.status,
                "filled_quantity": result.filled_quantity,
                "remaining_quantity": getattr(result, "remaining_quantity", None),
                "executed_amount": result.executed_amount,
                "reserved_amount": getattr(result, "reserved_amount", None),
                "reason": getattr(result, "reason", None) or None,
                "currency": "RUB",
            },
            lifecycle_state=state,
            operation_id=payload.order_id,
            external_id=result.order_id,
            safe_reconcile_supported=True,
            freshness="live",
        )

    def _exec_reconcile_operation(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: InvestAdapterCapabilities,
    ) -> AdapterResponse:
        """Сверяет квитанцию операции с обязательным соблюдением ``read_receipt`` при ``read_only_reconcile``."""
        assert isinstance(payload, ReconcileInvestOperationInput)
        service = self._require_service(
            "supports_reconcile_operation",
            "Подключённый адаптер не поддерживает сверку инвестиционных операций.",
        )
        request_fields: dict[str, Any] = {}
        if payload.from_bank_account_id is not None:
            request_fields["from_bank_account_id"] = payload.from_bank_account_id
        if payload.to_bank_account_id is not None:
            request_fields["to_bank_account_id"] = payload.to_bank_account_id
        if payload.initial_amount is not None:
            request_fields["initial_amount"] = format_money(payload.initial_amount)
        if payload.expected_rate is not None:
            request_fields["expected_rate"] = format_money(payload.expected_rate)
        if payload.expected_returned_amount is not None:
            request_fields["expected_returned_amount"] = format_money(payload.expected_returned_amount)
        if payload.term_months is not None:
            request_fields["term_months"] = payload.term_months
        if payload.strategy_id is not None:
            request_fields["strategy_id"] = payload.strategy_id
        if payload.previous_strategy_id is not None:
            request_fields["previous_strategy_id"] = payload.previous_strategy_id
        if payload.expected_strategy_terms is not None:
            request_fields["expected_strategy_terms"] = dict(payload.expected_strategy_terms)

        details: dict[str, Any] = {"request": request_fields}
        if payload.product_id is not None:
            details["product_id"] = payload.product_id
        if payload.broker_account_id is not None:
            details["broker_account_id"] = payload.broker_account_id

        op = _build_remote_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action=payload.action,
            connection_id=service.connection_id,
            nonce=payload.nonce,
            thread_id=payload.thread_id,
            expires_at=payload.expires_at,
            sent_at=payload.sent_at,
            status=payload.operation_status,
            details=details,
        )

        read_only_mode = bool(context.read_only_reconcile or payload.read_only_receipt)
        try:
            if read_only_mode:
                read_receipt = getattr(service, "read_receipt", None)
                if not callable(read_receipt):
                    return AdapterResponse(
                        data={
                            "found": False,
                            "operation_id": payload.operation_id,
                            "status": OperationLifecycleState.UNCERTAIN,
                            "read_only_used": True,
                        },
                        lifecycle_state=OperationLifecycleState.UNCERTAIN,
                        operation_id=payload.operation_id,
                        safe_reconcile_supported=True,
                        freshness="live",
                    )
                outcome = read_receipt(op)
            else:
                outcome = service.reconcile(op)
        except InvestProvenRejectionError as exc:
            ev = exc.evidence if isinstance(exc.evidence, dict) else {}
            return AdapterResponse(
                data={
                    "found": True,
                    "operation_id": payload.operation_id,
                    "status": OperationLifecycleState.REJECTED,
                    "receipt_id": ev.get("receipt_id"),
                    "product_id": ev.get("deposit_id") or ev.get("savings_id") or ev.get("broker_id"),
                    "deposit_id": ev.get("deposit_id"),
                    "savings_id": ev.get("savings_id"),
                    "broker_id": ev.get("broker_id"),
                    "expected_returned_amount": ev.get("expected_returned_amount"),
                    "reason_code": ev.get("reason_code"),
                    "rejected_reason_code": ev.get("reason_code"),
                    "read_only_used": read_only_mode,
                },
                lifecycle_state=OperationLifecycleState.REJECTED,
                operation_id=payload.operation_id,
                external_id=ev.get("receipt_id"),
                safe_reconcile_supported=True,
                freshness="live",
            )

        if outcome is None:
            return AdapterResponse(
                data={
                    "found": False,
                    "operation_id": payload.operation_id,
                    "status": OperationLifecycleState.UNCERTAIN,
                    "read_only_used": read_only_mode,
                },
                lifecycle_state=OperationLifecycleState.UNCERTAIN,
                operation_id=payload.operation_id,
                safe_reconcile_supported=True,
                freshness="live",
            )

        product_id = outcome.get("deposit_id") or outcome.get("savings_id") or outcome.get("broker_id")
        raw_acc = outcome.get("account_number")
        return AdapterResponse(
            data={
                "found": True,
                "operation_id": payload.operation_id,
                "status": OperationLifecycleState.COMPLETED,
                "receipt_id": outcome.get("receipt_id"),
                "product_id": product_id,
                "deposit_id": outcome.get("deposit_id"),
                "savings_id": outcome.get("savings_id"),
                "broker_id": outcome.get("broker_id"),
                "from_bank_account_id": outcome.get("from_bank_account_id"),
                "to_bank_account_id": outcome.get("to_bank_account_id"),
                "amount": outcome.get("amount"),
                "rate": outcome.get("rate"),
                "term_months": outcome.get("term_months"),
                "returned_amount": outcome.get("returned_amount"),
                "strategy_id": outcome.get("strategy_id"),
                "previous_strategy_id": outcome.get("previous_strategy_id"),
                "strategy_terms": outcome.get("strategy_terms"),
                "account_number": mask_account_number(raw_acc) if raw_acc else None,
                "read_only_used": read_only_mode,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            operation_id=payload.operation_id,
            external_id=str(product_id) if product_id is not None else outcome.get("receipt_id"),
            safe_reconcile_supported=True,
            freshness="live",
        )


class SimulationInvestAdapter(InvestProviderAdapter):
    """Специализированный адаптер учебной инвестиционной ветки поверх ``HttpInvestClient``."""

    def __init__(
        self,
        service: InvestService,
        *,
        trading: TradingAdapter | None = None,
        store: InvestStore | None = None,
        provider_id: str = "simulation-invest",
        connection_id: str | None = None,
    ) -> None:
        """Инициализирует адаптер учебной инвестиционной симуляции с явными возможностями."""
        caps = _default_capabilities(service, trading, store, close_broker_supported=False)
        super().__init__(
            service=service,
            trading=trading,
            store=store,
            provider_id=provider_id,
            connection_id=connection_id,
            environment=ConnectionEnvironment.SIMULATION,
            transport=TransportKind.HTTP_MTLS,
            capabilities=caps,
        )

    @classmethod
    def from_env(
        cls,
        *,
        trading: TradingAdapter | None = None,
        store: InvestStore | None = None,
        provider_id: str = "simulation-invest",
        connection_id: str | None = None,
    ) -> "SimulationInvestAdapter | None":
        """Создаёт ``SimulationInvestAdapter`` из переменных окружения или возвращает ``None``."""
        client = HttpInvestClient.from_env()
        if client is None:
            return None
        return cls(
            client,
            trading=trading,
            store=store,
            provider_id=provider_id,
            connection_id=connection_id,
        )


class PaperInvestTradingAdapter(InvestProviderAdapter):
    """Оборачивает произвольный ``TradingAdapter`` или ``PaperTradingAdapter`` без привязки к HTTP."""

    def __init__(
        self,
        trading: TradingAdapter,
        *,
        store: InvestStore | None = None,
        provider_id: str = "paper-trading",
        connection_id: str | None = None,
        environment: ConnectionEnvironment = ConnectionEnvironment.SIMULATION,
        transport: TransportKind = TransportKind.PAPER_ENGINE,
        capabilities: InvestAdapterCapabilities | None = None,
    ) -> None:
        """Инициализирует торговый адаптер поверх любого контракта ``TradingAdapter``."""
        resolved_caps = capabilities if capabilities is not None else _default_capabilities(None, trading, store)
        super().__init__(
            service=None,
            trading=trading,
            store=store,
            provider_id=provider_id,
            connection_id=connection_id or trading.connection_id,
            environment=environment,
            transport=transport,
            capabilities=resolved_caps,
        )


__all__ = [
    "InvestProviderAdapter",
    "PaperInvestTradingAdapter",
    "SimulationInvestAdapter",
    "translate_invest_error_to_tool_error",
    "translate_tool_error_to_invest_error",
]
