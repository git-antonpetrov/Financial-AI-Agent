"""Проверяет данные провайдера и строит снимки условий для инвестиционных черновиков."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import fields
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import re
from typing import Any, NoReturn
from uuid import uuid4

from ..privacy.engine import PrivacyEngine
from ..privacy.models import PrivacyDraftBinding, PrivacyPrincipal, PrivacyScope
from ..shared.models import format_money, validate_identifier, validate_money
from ..tools.capabilities import InvestAdapterCapabilities
from ..tools.connections import ConnectionEnvironment, ConnectionRegistry
from ..tools.contracts import (
    GetInvestCapabilitiesOutput,
    OperationLifecycleState,
    ToolDomain,
)
from ..tools.errors import ToolErrorCode
from ..tools.executor import AdapterRegistry, ToolExecutor
from ..tools.policies import ConfirmationEvidence, ToolPolicyContext
from ..tools.registry import build_default_tool_registry
from ..tools.results import ToolExecutionResult
from .models import (
    OPEN_ACTIONS,
    InvestClarification,
    InvestConfirmationError,
    InvestIntent,
    InvestOperation,
    InvestProvenRejectionError,
    InvestReadError,
    InvestRejectedError,
    InvestService,
    InvestTermsChangedError,
    InvestUncertainError,
    OrderStatus,
    TradingOrderResult,
    Quote,
    TradingAdapter,
)
from .store import InvestStore


_MAX_FAVORABLE_QUOTE_CHANGE = Decimal("0.02")
_SHARED_INVEST_TOOL_REGISTRY = build_default_tool_registry()
_INVEST_CAP_FIELDS = frozenset(item.name for item in fields(InvestAdapterCapabilities))
_REJECTION_INVEST_CODES = frozenset(
    {
        ToolErrorCode.OPERATION_REJECTED,
        ToolErrorCode.IDEMPOTENCY_CONFLICT,
        ToolErrorCode.DOMAIN_CONSTRAINT,
        ToolErrorCode.INSUFFICIENT_PERMISSIONS,
        ToolErrorCode.AUTHORIZATION_REQUIRED,
        ToolErrorCode.OPERATION_UNSUPPORTED,
        ToolErrorCode.CONFIRMATION_EXPIRED,
        ToolErrorCode.PRIVACY_CONSENT_REQUIRED,
        ToolErrorCode.CONNECTION_DISABLED,
    }
)
_UNCERTAIN_INVEST_CODES = frozenset(
    {
        ToolErrorCode.PROVIDER_UNAVAILABLE,
        ToolErrorCode.TOOL_UNAVAILABLE,
        ToolErrorCode.PROVIDER_NOT_CONNECTED,
        ToolErrorCode.INVALID_PROVIDER_RESPONSE,
        ToolErrorCode.INTERNAL_EXECUTION,
    }
)
_LIFECYCLE_TO_ORDER_STATUS: dict[OperationLifecycleState, OrderStatus] = {
    OperationLifecycleState.PENDING: "open",
    OperationLifecycleState.PARTIAL: "partially_filled",
    OperationLifecycleState.COMPLETED: "filled",
    OperationLifecycleState.CANCELLED: "cancelled",
    OperationLifecycleState.REJECTED: "rejected",
}


def _to_json_value(value: Any) -> Any:
    """Преобразует ``Decimal`` и ``datetime`` из контрактов в JSON-совместимые строки."""
    if isinstance(value, Decimal):
        return format_money(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Mapping):
        return {str(k): _to_json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_json_value(item) for item in value]
    return value


def _compact_product_dict(item: Any) -> dict[str, Any]:
    """Преобразует Pydantic-модель инвестиционного продукта в плоский словарь без ``None``."""
    raw = item.model_dump(mode="python")
    return {k: _to_json_value(v) for k, v in raw.items() if v is not None}


def _raise_invest_error_from_tool_result(result: ToolExecutionResult, *, is_read: bool) -> NoReturn:
    """Преобразует неуспешный ``ToolExecutionResult`` обратно в инвестиционное исключение."""
    error = result.error
    if error is None:
        if is_read:
            raise InvestReadError("Инвестиционный инструмент завершился без ответа.")
        raise InvestUncertainError("Инвестиционный инструмент не подтвердил результат.")

    msg = error.message
    code = error.code
    details = error.details if isinstance(error.details, Mapping) else {}
    if code in (ToolErrorCode.UNCERTAIN_OUTCOME, ToolErrorCode.TOOL_TIMEOUT):
        if is_read:
            raise InvestReadError(msg)
        raise InvestUncertainError(msg)
    if code == ToolErrorCode.CONFIRMATION_REQUIRED:
        raise InvestConfirmationError(msg)
    if code == ToolErrorCode.INVALID_TOOL_PARAMETERS:
        raise InvestClarification(msg)
    if code in _REJECTION_INVEST_CODES:
        if details.get("proven_rejection"):
            evidence = {str(k): v for k, v in details.items() if k != "proven_rejection"}
            raise InvestProvenRejectionError(evidence)
        if details.get("terms_changed"):
            raise InvestTermsChangedError(msg)
        raise InvestRejectedError(msg)
    if not is_read and code in _UNCERTAIN_INVEST_CODES:
        if result.lifecycle_state == OperationLifecycleState.REJECTED:
            raise InvestRejectedError(msg)
        raise InvestUncertainError(msg)
    raise InvestReadError(msg)


def _resolve_environment(service: InvestService | None) -> ConnectionEnvironment:
    """Определяет среду инвестиционного сервиса без привязки к симуляции."""
    raw = getattr(service, "environment", None) if service is not None else None
    if isinstance(raw, ConnectionEnvironment):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return ConnectionEnvironment(raw.strip())
        except ValueError:
            return ConnectionEnvironment.CUSTOM
    return ConnectionEnvironment.CUSTOM if service is not None else ConnectionEnvironment.LOCAL


class InvestToolSession:
    """Маршрутизирует инвестиционные и торговые операции через ``ToolExecutor``."""

    def __init__(
        self,
        *,
        service: InvestService | None = None,
        store: InvestStore | None = None,
        trading: TradingAdapter | None = None,
        tool_executor: ToolExecutor | None = None,
        connection_registry: ConnectionRegistry | None = None,
        adapter_registry: AdapterRegistry | None = None,
        capabilities: InvestAdapterCapabilities | None = None,
        connection_id: str | None = None,
        provider_id: str | None = None,
        privacy_engine: PrivacyEngine | None = None,
    ) -> None:
        """Создаёт локальный или использует переданный конвейер ``ToolExecutor``."""
        self._service = service
        self._store = store
        self._trading = trading
        self._external_executor = tool_executor
        self._external_conn_reg = connection_registry or (
            getattr(tool_executor, "_connection_registry", None) if tool_executor is not None else None
        )
        self._external_adapter_reg = adapter_registry or (
            getattr(tool_executor, "_adapter_registry", None) if tool_executor is not None else None
        )
        self._privacy_engine = privacy_engine
        self._explicit_connection_id = connection_id
        self._explicit_capabilities = capabilities

        if tool_executor is not None:
            self._service_adapter = None
            self._trading_adapter = None
            self._service_connection_id = connection_id or (service.connection_id if service is not None else None)
            self._trading_connection_id = (
                trading.connection_id if trading is not None else self._service_connection_id
            )
            return

        from ..adapters.invest import InvestProviderAdapter, TradingProviderAdapter

        env = _resolve_environment(service)
        self._service_adapter = InvestProviderAdapter(
            service=service,
            trading=trading,
            store=store,
            provider_id=provider_id or "invest-provider",
            connection_id=connection_id,
            environment=env,
            capabilities=capabilities,
        )
        self._service_connection_id = self._service_adapter.connection_id
        self._trading_adapter: TradingProviderAdapter | None = None
        if trading is not None and trading.connection_id != self._service_adapter.connection_id:
            self._trading_adapter = TradingProviderAdapter(
                trading,
                store=store,
                connection_id=trading.connection_id,
                environment=env,
                capabilities=self._service_adapter.capabilities,
            )
            self._trading_connection_id = self._trading_adapter.connection_id
        else:
            self._trading_connection_id = self._service_connection_id

    @property
    def service_connection_id(self) -> str:
        """Возвращает идентификатор основного инвестиционного подключения."""
        if self._service_connection_id is not None:
            return self._service_connection_id
        if self._service is not None:
            return self._service.connection_id
        raise InvestRejectedError("Инвестиционное подключение не настроено.")

    @property
    def trading_connection_id(self) -> str:
        """Возвращает идентификатор торгового подключения."""
        if self._trading_connection_id is not None:
            return self._trading_connection_id
        return self.service_connection_id

    def set_privacy_engine(self, privacy_engine: PrivacyEngine | None) -> None:
        """Обновляет привязанный ``PrivacyEngine`` для проверок секретов в локальном ``ToolExecutor``."""
        self._privacy_engine = privacy_engine

    def provider_for(self, client_id: str, connection_id: str) -> str | None:
        """Определяет провайдера из реестра подключений владельца."""
        return self._executor_for(client_id).provider_for(ToolDomain.INVEST, client_id, connection_id)

    def _executor_for(self, client_id: str) -> ToolExecutor:
        """Возвращает внешний либо локально собранный ``ToolExecutor`` для указанного владельца."""
        if self._external_executor is not None:
            return self._external_executor
        assert self._service_adapter is not None
        conn_reg = ConnectionRegistry()
        conn_reg.register(self._service_adapter.build_trusted_connection(owner_client_id=client_id))
        adapter_reg = AdapterRegistry()
        adapter_reg.register(self._service_adapter)
        if self._trading_adapter is not None:
            conn_reg.register(self._trading_adapter.build_trusted_connection(owner_client_id=client_id))
            adapter_reg.register(self._trading_adapter)
        return ToolExecutor(
            _SHARED_INVEST_TOOL_REGISTRY,
            conn_reg,
            adapter_reg,
            privacy_engine=self._privacy_engine,
        )

    def _resolve_target_connection(
        self,
        *,
        is_trading: bool = False,
        explicit_connection_id: str | None = None,
    ) -> str | None:
        """Определяет ``connection_id`` для маршрутизации между продуктами и торговыми заявками."""
        if explicit_connection_id is not None:
            return explicit_connection_id
        if is_trading and self._trading_connection_id is not None:
            return self._trading_connection_id
        if self._explicit_connection_id is not None:
            return self._explicit_connection_id
        return self._service_connection_id

    def _call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        client_id: str,
        is_read: bool,
        is_trading: bool = False,
        explicit_connection_id: str | None = None,
        is_retry: bool = False,
        read_only_reconcile: bool = False,
        thread_id: str | None = None,
        origin_connection_id: str | None = None,
        confirmation: ConfirmationEvidence | None = None,
        privacy_principal: PrivacyPrincipal | None = None,
        now: datetime | None = None,
    ) -> ToolExecutionResult:
        """Выполняет зарегистрированный инвестиционный инструмент через ``ToolExecutor``."""
        clean_client_id = validate_identifier(client_id, field_name="client_id")
        args = dict(arguments)
        target_conn = self._resolve_target_connection(
            is_trading=is_trading,
            explicit_connection_id=explicit_connection_id,
        )
        if target_conn is not None and "connection_id" not in args:
            args["connection_id"] = target_conn

        permissions = frozenset({"invest:read"}) if is_read else frozenset({"invest:read", "invest:write"})
        policy_context = ToolPolicyContext(
            caller_client_id=clean_client_id,
            caller_permissions=permissions,
            thread_id=thread_id,
            is_retry=is_retry,
            read_only_reconcile=read_only_reconcile,
            origin_connection_id=origin_connection_id,
            confirmation=confirmation,
            privacy_consent_granted=True,
            now=now,
        )
        executor = self._executor_for(clean_client_id)
        res = executor.execute(
            domain=ToolDomain.INVEST,
            name=tool_name,
            arguments=args,
            policy_context=policy_context,
            privacy_principal=privacy_principal,
            preserve_masked_output=True,
        )
        if not res.ok or res.data is None:
            _raise_invest_error_from_tool_result(res, is_read=is_read)
        return res

    def get_capabilities_output(self, client_id: str) -> GetInvestCapabilitiesOutput:
        """Запрашивает карту возможностей подключения через ``invest.capabilities``."""
        res = self._call(
            "capabilities",
            {"client_id": client_id},
            client_id=client_id,
            is_read=True,
        )
        assert isinstance(res.data, GetInvestCapabilitiesOutput)
        if self._service_connection_id is None:
            self._service_connection_id = res.connection_id
        return res.data

    def get_capabilities(self, client_id: str) -> InvestAdapterCapabilities:
        """Возвращает объект ``InvestAdapterCapabilities`` по результатам вызова ``capabilities``."""
        if self._explicit_capabilities is not None:
            return self._explicit_capabilities
        out = self.get_capabilities_output(client_id)
        kwargs: dict[str, Any] = {k: bool(v) for k, v in out.capabilities.items() if k in _INVEST_CAP_FIELDS}
        kwargs["supported_instruments"] = tuple(out.supported_instruments)
        kwargs["read_only"] = bool(out.read_only)
        return InvestAdapterCapabilities(**kwargs)

    def get_portfolio(self, client_id: str) -> dict[str, Any]:
        """Читает инвестиционный портфель владельца через ``invest.portfolio``."""
        res = self._call("portfolio", {"client_id": client_id}, client_id=client_id, is_read=True)
        data = res.data
        assert data is not None
        out: dict[str, Any] = {
            "deposits": [_compact_product_dict(item) for item in data.deposits],
            "savings_accounts": [_compact_product_dict(item) for item in data.savings_accounts],
            "broker_accounts": [_compact_product_dict(item) for item in data.broker_accounts],
        }
        if data.positions:
            out["positions"] = [_compact_product_dict(item) for item in data.positions]
        return out

    def get_product_terms(self, client_id: str) -> dict[str, Any]:
        """Читает действующие ставки и сроки продуктов через ``invest.product_terms``."""
        res = self._call("product_terms", {"client_id": client_id}, client_id=client_id, is_read=True)
        data = res.data
        assert data is not None
        return {
            "deposit_rates": {k: format_money(v) for k, v in data.deposit_rates.items()},
            "savings_account_rate": format_money(data.savings_account_rate),
        }

    def get_funding_accounts(self, client_id: str) -> list[dict[str, Any]]:
        """Читает доступные счета финансирования через ``invest.funding_accounts``."""
        res = self._call("funding_accounts", {"client_id": client_id}, client_id=client_id, is_read=True)
        data = res.data
        assert data is not None
        return [_compact_product_dict(item) for item in data.accounts]

    def get_strategies(self, client_id: str) -> list[dict[str, Any]]:
        """Читает каталог стратегий провайдера через ``invest.strategies``."""
        res = self._call("strategies", {"client_id": client_id}, client_id=client_id, is_read=True)
        data = res.data
        assert data is not None
        return [_compact_product_dict(item) for item in data.strategies]

    def get_quote(self, client_id: str, instrument: str, *, now: datetime) -> dict[str, Any]:
        """Запрашивает котировку через ``invest.quote``."""
        res = self._call(
            "quote",
            {"client_id": client_id, "instrument": instrument, "now": now},
            client_id=client_id,
            is_read=True,
            is_trading=True,
            now=now,
        )
        data = res.data
        assert data is not None
        return {
            "instrument": data.instrument,
            "price": format_money(data.price),
            "lot_size": data.lot_size,
            "quoted_at": data.quoted_at.isoformat(),
            "expires_at": data.expires_at.isoformat(),
        }

    def pause_strategy(self, *, client_id: str, strategy_id: str) -> dict[str, Any]:
        """Приостанавливает стратегию через ``invest.pause_strategy``."""
        res = self._call(
            "pause_strategy",
            {"client_id": client_id, "strategy_id": strategy_id},
            client_id=client_id,
            is_read=False,
        )
        data = res.data
        assert data is not None
        return data.model_dump(mode="python")

    def execute_remote_operation(
        self,
        operation: InvestOperation,
        *,
        privacy_binding: PrivacyDraftBinding | None = None,
    ) -> dict[str, Any]:
        """Исполняет удалённую подтверждённую инвестиционную операцию через ``ToolExecutor``."""
        details = operation.details
        req = details.get("request", {})
        args: dict[str, Any] = {
            "client_id": operation.client_id,
            "operation_id": operation.operation_id,
            "nonce": operation.nonce,
            "thread_id": operation.thread_id,
            "expires_at": operation.expires_at,
            "sent_at": operation.sent_at,
        }
        if operation.action == "open_deposit":
            args.update(
                from_bank_account_id=req["from_bank_account_id"],
                initial_amount=Decimal(str(req["initial_amount"])),
                term_months=int(req["term_months"]),
                expected_rate=Decimal(str(req["expected_rate"])),
            )
        elif operation.action in ("close_deposit", "close_savings"):
            args.update(
                product_id=details["product_id"],
                to_bank_account_id=req["to_bank_account_id"],
                expected_returned_amount=Decimal(str(req["expected_returned_amount"])),
            )
        elif operation.action == "open_savings":
            args.update(
                from_bank_account_id=req["from_bank_account_id"],
                initial_amount=Decimal(str(req["initial_amount"])),
                expected_rate=Decimal(str(req["expected_rate"])),
            )
        elif operation.action == "open_broker_account":
            args.update(
                from_bank_account_id=req["from_bank_account_id"],
                initial_amount=Decimal(str(req["initial_amount"])),
            )
        elif operation.action == "close_broker_account":
            args = {
                "client_id": operation.client_id,
                "operation_id": operation.operation_id,
                "broker_account_id": details["broker_account_id"],
                "to_bank_account_id": req["to_bank_account_id"],
                "expected_returned_amount": Decimal(req["expected_returned_amount"]),
            }
        elif operation.action == "subscribe_catalog_strategy":
            args.update(
                broker_account_id=details["broker_account_id"],
                strategy_id=req["strategy_id"],
                previous_strategy_id=req.get("previous_strategy_id"),
                expected_strategy_terms=dict(req["expected_strategy_terms"]),
            )
        elif operation.action == "unsubscribe_catalog_strategy":
            args.update(
                broker_account_id=details["broker_account_id"],
                previous_strategy_id=req["previous_strategy_id"],
            )
        else:
            raise InvestRejectedError("Неподдерживаемое удалённое действие.")

        confirmation = ConfirmationEvidence(
            confirmed=True,
            confirmed_connection_id=operation.connection_id,
            confirmed_provider_id=operation.provider_id,
            operation_id=operation.operation_id,
            expires_at=operation.expires_at,
            privacy_binding=privacy_binding,
            privacy_consent_granted=True,
        )
        principal = PrivacyPrincipal(operation.client_id, PrivacyScope.DIALOG, operation.thread_id)
        res = self._call(
            operation.action,
            args,
            client_id=operation.client_id,
            is_read=False,
            explicit_connection_id=operation.connection_id,
            thread_id=operation.thread_id,
            confirmation=confirmation,
            privacy_principal=principal,
        )
        assert res.data is not None
        raw = res.data.model_dump(mode="python")
        outcome: dict[str, Any] = {
            key: _to_json_value(val)
            for key, val in raw.items()
            if val is not None and key != "status"
        }
        if operation.action == "unsubscribe_catalog_strategy":
            outcome["strategy_id"] = raw.get("strategy_id")
        return outcome

    def reconcile_remote_operation(
        self,
        operation: InvestOperation,
        *,
        read_only: bool,
        privacy_binding: PrivacyDraftBinding | None = None,
    ) -> dict[str, Any] | None:
        """Сверяет удалённую инвестиционную операцию с обязательным соблюдением ``read_only_reconcile``."""
        details = operation.details
        req = details.get("request", {})
        args: dict[str, Any] = {
            "client_id": operation.client_id,
            "operation_id": operation.operation_id,
            "action": operation.action,
            "nonce": operation.nonce,
            "sent_at": operation.sent_at,
            "thread_id": operation.thread_id,
            "expires_at": operation.expires_at,
            "product_id": details.get("product_id"),
            "broker_account_id": details.get("broker_account_id"),
            "from_bank_account_id": req.get("from_bank_account_id"),
            "to_bank_account_id": req.get("to_bank_account_id"),
            "initial_amount": Decimal(str(req["initial_amount"])) if req.get("initial_amount") is not None else None,
            "expected_rate": Decimal(str(req["expected_rate"])) if req.get("expected_rate") is not None else None,
            "expected_returned_amount": (
                Decimal(str(req["expected_returned_amount"]))
                if req.get("expected_returned_amount") is not None
                else None
            ),
            "term_months": req.get("term_months"),
            "strategy_id": req.get("strategy_id"),
            "previous_strategy_id": req.get("previous_strategy_id"),
            "expected_strategy_terms": req.get("expected_strategy_terms"),
            "operation_status": "uncertain" if operation.status == "uncertain" else "sending",
            "read_only_receipt": read_only,
        }
        confirmation = ConfirmationEvidence(
            confirmed=not read_only,
            confirmed_connection_id=operation.connection_id,
            confirmed_provider_id=operation.provider_id,
            operation_id=operation.operation_id,
            expires_at=None if read_only else operation.expires_at,
            privacy_binding=privacy_binding,
            privacy_binding_expired_or_consumed=read_only,
            privacy_consent_granted=True,
        )
        res = self._call(
            "reconcile_operation",
            args,
            client_id=operation.client_id,
            is_read=read_only,
            explicit_connection_id=operation.connection_id,
            is_retry=True,
            read_only_reconcile=read_only,
            thread_id=operation.thread_id,
            origin_connection_id=operation.connection_id,
            confirmation=confirmation,
        )
        data = res.data
        assert data is not None
        if data.status == OperationLifecycleState.REJECTED:
            raw = data.model_dump(mode="python")
            evidence = {
                key: _to_json_value(raw[key])
                for key in (
                    "receipt_id",
                    "deposit_id",
                    "savings_id",
                    "broker_id",
                    "expected_returned_amount",
                    "reason_code",
                )
                if raw.get(key) is not None
            }
            if "reason_code" not in evidence and raw.get("rejected_reason_code") is not None:
                evidence["reason_code"] = raw["rejected_reason_code"]
            raise InvestProvenRejectionError(evidence)
        if not data.found or data.status != OperationLifecycleState.COMPLETED:
            return None
        raw = data.model_dump(mode="python")
        outcome = {
            key: _to_json_value(val)
            for key, val in raw.items()
            if val is not None
            and key
            not in (
                "found",
                "operation_id",
                "status",
                "product_id",
                "reason_code",
                "rejected_reason_code",
                "read_only_used",
                "expected_returned_amount",
            )
        }
        if operation.action == "unsubscribe_catalog_strategy":
            outcome["strategy_id"] = raw.get("strategy_id")
        return outcome

    def place_order(
        self,
        operation: InvestOperation,
        *,
        privacy_binding: PrivacyDraftBinding | None = None,
        now: datetime | None = None,
    ) -> TradingOrderResult:
        """Размещает торговую заявку через ``invest.create_order``."""
        details = operation.details
        args = {
            "client_id": operation.client_id,
            "operation_id": operation.operation_id,
            "strategy_id": details["strategy_id"],
            "version": int(details["version"]),
            "broker_account_id": details["broker_account_id"],
            "instrument": details["instrument"],
            "quantity": int(details["quantity"]),
            "side": details.get("side", "buy"),
            "order_type": details.get("order_type", "limit"),
            "lot_size": int(details["lot_size"]),
            "limit_price": Decimal(str(details["limit_price"])),
            "cost": Decimal(str(details["cost"])),
            "currency": "RUB",
            "quoted_at": datetime.fromisoformat(details["quoted_at"]),
            "quote_expires_at": datetime.fromisoformat(details["quote_expires_at"]),
            "thread_id": operation.thread_id,
            "expires_at": operation.expires_at,
        }
        confirmation = ConfirmationEvidence(
            confirmed=True,
            confirmed_connection_id=operation.connection_id,
            confirmed_provider_id=operation.provider_id,
            operation_id=operation.operation_id,
            expires_at=operation.expires_at,
            privacy_binding=privacy_binding,
            privacy_consent_granted=True,
        )
        res = self._call(
            "create_order",
            args,
            client_id=operation.client_id,
            is_read=False,
            is_trading=True,
            explicit_connection_id=operation.connection_id,
            thread_id=operation.thread_id,
            confirmation=confirmation,
            now=now,
        )
        data = res.data
        assert data is not None
        status = data.order_status or _LIFECYCLE_TO_ORDER_STATUS[data.status]
        return TradingOrderResult(
            order_id=data.order_id,
            status=status,
            filled_quantity=data.filled_quantity,
            executed_amount=data.executed_amount,
        )

    def cancel_order(
        self,
        operation: InvestOperation,
        *,
        privacy_binding: PrivacyDraftBinding | None = None,
        now: datetime | None = None,
    ) -> TradingOrderResult:
        """Отменяет остаток торговой заявки через ``invest.cancel_order``."""
        details = operation.details
        args = {
            "client_id": operation.client_id,
            "operation_id": operation.operation_id,
            "order_id": details["order_id"],
            "expected_status": details["status"],
            "filled_quantity": int(details["filled_quantity"]),
            "thread_id": operation.thread_id,
            "expires_at": operation.expires_at,
        }
        confirmation = ConfirmationEvidence(
            confirmed=True,
            confirmed_connection_id=operation.connection_id,
            confirmed_provider_id=operation.provider_id,
            operation_id=operation.operation_id,
            expires_at=operation.expires_at,
            privacy_binding=privacy_binding,
            privacy_consent_granted=True,
        )
        res = self._call(
            "cancel_order",
            args,
            client_id=operation.client_id,
            is_read=False,
            is_trading=True,
            explicit_connection_id=operation.connection_id,
            thread_id=operation.thread_id,
            confirmation=confirmation,
            now=now,
        )
        data = res.data
        assert data is not None
        status = data.order_status or _LIFECYCLE_TO_ORDER_STATUS[data.status]
        return TradingOrderResult(
            order_id=data.order_id,
            status=status,
            filled_quantity=data.filled_quantity,
            executed_amount=data.executed_amount,
        )

    def reconcile_order(
        self,
        client_id: str,
        order_id: str,
        *,
        connection_id: str | None = None,
        now: datetime | None = None,
    ) -> TradingOrderResult | None:
        """Сверяет подтверждённое состояние торгового поручения через ``invest.reconcile_order``."""
        res = self._call(
            "reconcile_order",
            {"client_id": client_id, "order_id": order_id},
            client_id=client_id,
            is_read=True,
            is_trading=True,
            explicit_connection_id=connection_id,
            is_retry=True,
            origin_connection_id=connection_id,
            now=now,
        )
        data = res.data
        assert data is not None
        if not data.found or data.status is None or data.filled_quantity is None or data.executed_amount is None:
            return None
        status = data.order_status or _LIFECYCLE_TO_ORDER_STATUS[data.status]
        return TradingOrderResult(
            order_id=data.order_id,
            status=status,
            filled_quantity=data.filled_quantity,
            executed_amount=data.executed_amount,
        )


class InvestTools:
    """Обращается к адаптерам и проверяет предложения модели без изменения финансовых данных."""

    def __init__(
        self,
        service: InvestService,
        store: InvestStore,
        trading: TradingAdapter | None = None,
        *,
        tool_session: InvestToolSession | None = None,
        capabilities: InvestAdapterCapabilities | None = None,
    ) -> None:
        """Связывает проверки с общим слоем адаптеров и локальным журналом."""
        self.service = service
        self.store = store
        self.trading = trading
        self._tool_session = tool_session or InvestToolSession(
            service=service,
            store=store,
            trading=trading,
            capabilities=capabilities,
        )

    def remote_details(self, intent: InvestIntent, client_id: str) -> dict[str, Any]:
        """Готовит тело подтверждаемой команды из проверенных условий и реквизитов."""
        if intent.action in OPEN_ACTIONS:
            return self._open(intent, client_id)
        if intent.action in ("close_deposit", "close_savings"):
            return self._close(intent, client_id)
        if intent.action == "close_broker_account":
            if not self._tool_session.get_capabilities(client_id).supports_close_broker_account:
                raise InvestRejectedError("Подключение не поддерживает закрытие брокерского счёта.")
            broker = self.product(client_id, "broker_accounts", intent.broker_account_id or intent.product_id)
            account = self.funding_account(client_id, intent.bank_account_id)
            amount = format_money(validate_money(broker["balance"], require_positive=False))
            return {
                "broker_account_id": broker["id"],
                "funding_account": _summary(account),
                "request": {"to_bank_account_id": account["id"], "expected_returned_amount": amount},
            }
        return self._catalog(intent, client_id)

    def _open(self, intent: InvestIntent, client_id: str) -> dict[str, Any]:
        """Выбирает рублёвый счёт и фиксирует действующие условия открытия."""
        if intent.amount is None:
            raise InvestClarification("Укажи сумму открытия продукта в рублях.")
        amount = validate_money(intent.amount)
        account = self.funding_account(client_id, intent.bank_account_id)
        if validate_money(account["balance"], require_positive=False) < amount:
            raise InvestRejectedError("На выбранном счёте недостаточно средств.")

        request = {"initial_amount": format_money(amount), "from_bank_account_id": account["id"]}
        if intent.action == "open_deposit":
            rates = self._tool_session.get_product_terms(client_id)["deposit_rates"]
            term = intent.term_months
            if term is None or str(term) not in rates:
                raise InvestClarification("Выбери доступный срок вклада.", {"deposit_rates": rates})
            request.update(term_months=term, expected_rate=rates[str(term)])
        elif intent.action == "open_savings":
            request["expected_rate"] = self._tool_session.get_product_terms(client_id)["savings_account_rate"]
        return {"request": request, "funding_account": _summary(account)}

    def _close(self, intent: InvestIntent, client_id: str) -> dict[str, Any]:
        """Сверяет активный продукт, счёт возврата и отображаемую сумму."""
        category = "deposits" if intent.action == "close_deposit" else "savings_accounts"
        product = self.product(client_id, category, intent.product_id)
        account = self.funding_account(client_id, intent.bank_account_id)
        amount = format_money(validate_money(product["balance"], require_positive=False))
        return {
            "product_id": product["id"], "funding_account": _summary(account),
            "request": {"to_bank_account_id": account["id"], "expected_returned_amount": amount},
        }

    def _catalog(self, intent: InvestIntent, client_id: str) -> dict[str, Any]:
        """Сверяет текущую подписку счёта и состояние выбранной каталожной записи."""
        broker = self.product(client_id, "broker_accounts", intent.broker_account_id)
        previous = broker.get("strategy_id")
        request: dict[str, Any] = {"previous_strategy_id": previous}
        if intent.action == "subscribe_catalog_strategy":
            catalog = self._tool_session.get_strategies(client_id)
            if intent.catalog_strategy_id is None:
                raise InvestClarification("Укажи идентификатор стратегии из каталога.", {"strategies": catalog})
            selected = next((item for item in catalog if item["id"] == intent.catalog_strategy_id), None)
            if selected is None:
                raise InvestRejectedError("Стратегия каталога не найдена.")
            if previous == selected["id"]:
                raise InvestRejectedError("Брокерский счёт уже подписан на эту стратегию.")
            terms = {
                field: selected.get(field)
                for field in ("id", "name", "risk_level", "instruments", "commission_fee", "expected_yield")
            }
            request.update(strategy_id=selected["id"], expected_strategy_terms=terms)
        elif previous is None:
            raise InvestRejectedError("У брокерского счёта нет действующей каталожной подписки.")
        return {"broker_account_id": broker["id"], "request": request}

    def funding_account(self, client_id: str, account_id: str | None) -> dict[str, Any]:
        """Выбирает активный рублёвый счёт владельца, уточняя неоднозначный выбор."""
        accounts = self._tool_session.get_funding_accounts(client_id)
        eligible = [
            item for item in accounts
            if item["status"] == "active" and item.get("currency") == "RUB" and item["client_id"] == client_id
        ]
        return _select(eligible, account_id, "банковского счёта")

    def product(self, client_id: str, category: str, product_id: str | None) -> dict[str, Any]:
        """Выбирает активный продукт только среди продуктов доверенного владельца."""
        eligible = [
            item for item in self._tool_session.get_portfolio(client_id)[category]
            if item["status"] == "active" and item["client_id"] == client_id
        ]
        return _select(eligible, product_id, "инвестиционного продукта")

    def strategy_details(self, intent: InvestIntent, client_id: str, now: datetime) -> dict[str, Any]:
        """Формирует версию стратегии с детерминированными правилами и условиями остановки."""
        previous = None
        if intent.action != "design_strategy":
            previous = self.strategy(client_id, intent.strategy_id)
        if intent.action in ("resume_strategy", "complete_strategy"):
            assert previous is not None
            if intent.action == "complete_strategy":
                if previous["status"] not in ("active", "paused"):
                    raise InvestRejectedError("Стратегия уже завершена.")
                return dict(previous)
            if previous["status"] != "paused":
                raise InvestRejectedError("Возобновить можно только приостановленную стратегию.")
            self._assert_broker_connection(previous)
            self.product(client_id, "broker_accounts", previous["broker_account_id"])
            if now >= datetime.fromisoformat(previous["horizon_ends_at"]):
                raise InvestRejectedError("Срок стратегии истёк. Подготовь новую версию.")
            return {key: value for key, value in previous.items() if key != "status"}
        context = intent.strategy
        if context is None:
            raise InvestClarification("Укажи цель, горизонт, ликвидность, инструменты, бюджет и допустимый риск.")
        broker_id = intent.broker_account_id or (previous["broker_account_id"] if previous else None)
        broker = self.product(client_id, "broker_accounts", broker_id)
        if previous and broker["id"] != previous["broker_account_id"]:
            raise InvestRejectedError("Для другого брокерского счёта создай отдельную стратегию.")
        instruments = sorted({item.upper() for item in context.instruments})
        caps = self._tool_session.get_capabilities(client_id)
        supported = caps.supported_instruments
        if supported and not set(instruments).issubset(supported):
            raise InvestClarification("Выбери инструменты из каталога подключённого провайдера.",
                                      {"instruments": list(supported)})
        budget = validate_money(context.budget)
        risk_fraction = {"low": Decimal("0.25"), "medium": Decimal("0.70"), "high": Decimal("1.00")}
        max_order = format_money(budget * risk_fraction[context.risk])
        if Decimal(max_order) <= 0:
            raise InvestClarification("Бюджет стратегии слишком мал для поручений.")
        goal = re.sub(r"(?<!\d)(?:\d[ -]?){13,18}\d(?!\d)", "[номер скрыт]", context.goal)
        specifications = {
            "goal": goal, "horizon_months": context.horizon_months, "liquidity": context.liquidity,
            "instruments": instruments, "budget": format_money(budget), "risk": context.risk,
            "broker_account_id": broker["id"], "broker_connection_id": self._tool_session.service_connection_id,
        }
        if previous and all(previous.get(key) == value for key, value in specifications.items()):
            raise InvestRejectedError("Условия стратегии совпадают с текущей версией.")
        return {
            **specifications,
            "strategy_id": previous["strategy_id"] if previous else str(uuid4()),
            "version": previous["version"] + 1 if previous else 1,
            "horizon_ends_at": (now + timedelta(days=30 * context.horizon_months)).isoformat(),
            "rules": {"max_order_amount": max_order, "side": "buy", "order_type": "limit", "require_approval": True},
            "stop_conditions": ["paused", "expired_horizon", "insufficient_budget", "unavailable_quote"],
        }

    def strategy(self, client_id: str, strategy_id: str | None) -> dict[str, Any]:
        """Требует однозначного идентификатора актуальной версии стратегии."""
        strategy_id = _required_id(strategy_id, "пользовательской стратегии")
        strategy = self.store.strategy(client_id, strategy_id)
        if strategy is None:
            raise InvestRejectedError("Стратегия владельца не найдена.")
        return strategy

    def order_details(self, intent: InvestIntent, client_id: str, now: datetime) -> dict[str, Any]:
        """Готовит цену и количество поручения по разрешённому инструменту и лимиту стратегии."""
        strategy = self.strategy(client_id, intent.strategy_id)
        self._assert_trade_strategy(strategy, client_id, now)
        instrument = _required_id(intent.instrument, "инструмента").upper()
        if instrument not in strategy["instruments"]:
            raise InvestRejectedError("Инструмент отсутствует в подтверждённой версии стратегии.")
        if intent.quantity is None:
            raise InvestClarification("Укажи количество бумаг торгового поручения.")
        caps = self._tool_session.get_capabilities(client_id)
        if not caps.supports_create_order or not caps.supports_quote:
            raise InvestRejectedError("Подключённый адаптер не поддерживает выставление торговых заявок.")
        quote = self._tool_session.get_quote(client_id, instrument, now=now)
        quoted_at = datetime.fromisoformat(quote["quoted_at"])
        quote_expires_at = datetime.fromisoformat(quote["expires_at"])
        if not quoted_at <= now < quote_expires_at:
            raise InvestRejectedError("Котировка недоступна или просрочена.")
        lot_size = int(quote["lot_size"])
        price = Decimal(str(quote["price"]))
        if intent.quantity % lot_size:
            raise InvestClarification("Количество бумаг должно быть кратно размеру лота.", {"lot_size": lot_size})
        cost = price * intent.quantity
        if cost > Decimal(strategy["rules"]["max_order_amount"]):
            raise InvestRejectedError("Сумма превышает лимит одного поручения по стратегии.")
        return {
            "strategy_id": strategy["strategy_id"], "version": strategy["version"], "instrument": instrument,
            "broker_account_id": strategy["broker_account_id"], "quantity": intent.quantity,
            "side": "buy", "order_type": "limit", "lot_size": lot_size, "limit_price": format_money(price),
            "cost": format_money(cost), "quoted_at": quote["quoted_at"],
            "quote_expires_at": quote["expires_at"],
        }

    def order_current(self, order: dict[str, Any], client_id: str, now: datetime) -> bool:
        """Перепроверяет владельца, версию, цену, лот и лимиты непосредственно перед резервом."""
        strategy = self.strategy(client_id, order["strategy_id"])
        self._assert_trade_strategy(strategy, client_id, now)
        if strategy["version"] != order["version"] or strategy["broker_account_id"] != order["broker_account_id"]:
            raise InvestRejectedError("Версия стратегии изменилась. Подготовь новое поручение.")
        if order["instrument"] not in strategy["instruments"] or (
            Decimal(order["cost"]) > Decimal(strategy["rules"]["max_order_amount"])
        ):
            raise InvestRejectedError("Поручение выходит за пределы подтверждённых правил.")
        quote_dict = self._tool_session.get_quote(client_id, order["instrument"], now=now)
        quote = Quote(
            instrument=quote_dict["instrument"],
            price=Decimal(str(quote_dict["price"])),
            lot_size=int(quote_dict["lot_size"]),
            quoted_at=datetime.fromisoformat(quote_dict["quoted_at"]),
            expires_at=datetime.fromisoformat(quote_dict["expires_at"]),
        )
        return _quote_is_acceptable(quote, order, now)

    def _assert_trade_strategy(self, strategy: dict[str, Any], client_id: str, now: datetime) -> None:
        """Разрешает новые поручения только в активной версии с действующим счётом и горизонтом."""
        if strategy["status"] != "active":
            raise InvestRejectedError("Стратегия приостановлена или версия уже недействительна.")
        if now >= datetime.fromisoformat(strategy["horizon_ends_at"]):
            raise InvestRejectedError("Горизонт подтверждённой стратегии истёк.")
        self._assert_broker_connection(strategy)
        self.product(client_id, "broker_accounts", strategy["broker_account_id"])

    def _assert_broker_connection(self, strategy: dict[str, Any]) -> None:
        """Требует действующее подключение, по которому был подтверждён брокерский счёт."""
        if strategy["broker_connection_id"] != self._tool_session.service_connection_id:
            raise InvestRejectedError("Изменилось исходное брокерское подключение. Подготовь новую версию стратегии.")

    def quote_data(self, instrument: str | None, *, client_id: str | None = None) -> dict[str, Any]:
        """Возвращает цену и время действия котировки в JSON через ``ToolExecutor``."""
        clean_instrument = _required_id(instrument, "торгового инструмента").upper()
        owner_id = client_id or "invest-reader"
        return self._tool_session.get_quote(owner_id, clean_instrument, now=datetime.now(UTC))


def _required_id(value: str | None, label: str) -> str:
    """Требует идентификатор указанного предмета и проверяет его пригодность."""
    if value is None:
        raise InvestClarification(f"Укажи идентификатор {label}.")
    return validate_identifier(value)


def _select(rows: list[dict[str, Any]], row_id: str | None, label: str) -> dict[str, Any]:
    """Выбирает ровно одну подходящую запись или возвращает уточнение."""
    if row_id is not None:
        clean_id = validate_identifier(row_id)
        match = next((item for item in rows if item["id"] == clean_id), None)
        if match is None:
            raise InvestRejectedError(f"Активной записи {label} для этого клиента нет.")
        return match
    if len(rows) == 1:
        return rows[0]
    if not rows:
        raise InvestRejectedError(f"Активных записей {label} для этого клиента нет.")
    raise InvestClarification(f"Выбери идентификатор {label}.", {"options": [_summary(item) for item in rows]})


def _summary(row: dict[str, Any]) -> dict[str, Any]:
    """Возвращает идентификатор и уже замаскированный номер для подтверждения."""
    return {"id": row["id"], "account_number": row.get("account_number", "****")}


def _quote_is_acceptable(quote: Quote, draft: dict[str, Any], now: datetime) -> bool:
    """Отклоняет просроченную цену, изменение лота или выход цены за лимит."""
    price_limit = Decimal(draft["limit_price"])
    return (
        datetime.fromisoformat(draft["quoted_at"]) <= now < datetime.fromisoformat(draft["quote_expires_at"])
        and quote.quoted_at <= now < quote.expires_at
        and quote.instrument == draft["instrument"]
        and price_limit * (1 - _MAX_FAVORABLE_QUOTE_CHANGE) <= quote.price <= price_limit
        and quote.lot_size == draft["lot_size"]
        and draft["quantity"] % quote.lot_size == 0
        and price_limit * draft["quantity"] == Decimal(draft["cost"])
    )
