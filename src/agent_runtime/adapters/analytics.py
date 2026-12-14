"""Реализует read-only адаптеры источников аналитики поверх читателей и TrustedConnection."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from pydantic import BaseModel

from ..analytics.models import (
    ALL_ANALYTICS_DOMAINS,
    AnalyticsBankReader,
    AnalyticsDigitalReader,
    AnalyticsDomain,
    AnalyticsInvestReader,
    wrap_bank_reader,
    wrap_digital_reader,
    wrap_invest_reader,
)
from ..analytics.sources import fetch_bank_snapshot, fetch_digital_snapshot, fetch_invest_snapshot
from ..analytics.store import AnalyticsStore
from ..bank.models import BankAccount, BankServiceReadError, BankTransaction
from ..digital.models import DigitalReadError, DigitalRejectedError
from ..invest.models import InvestReadError
from ..invest.store import InvestStore
from ..shared.models import AnalyticsAccessDenied, validate_identifier
from ..tools.capabilities import AnalyticsSourceCapabilities, extract_analytics_capability_names
from ..tools.connections import (
    ConnectionEnvironment,
    ConnectionRegistry,
    resolve_connection,
    ConnectionStatus,
    TransportKind,
    TrustedConnection,
)
from ..tools.contracts import (
    AnalyticsSnapshotInput,
    OperationKind,
    OperationLifecycleState,
    StoredSnapshotsInput,
    ToolDomain,
)
from ..tools.errors import (
    InsufficientPermissionsError,
    InvalidProviderResponseError,
    OperationRejectedError,
    OperationUnsupportedError,
    ProviderUnavailableError,
    ToolExecutionError,
    ToolNotFoundError,
    sanitize_tool_error_message,
)
from .base import AdapterCallContext, AdapterResponse


def _resolve_source_environment(
    explicit: ConnectionEnvironment | str | None,
    wrapped_reader: Any,
) -> ConnectionEnvironment:
    """Определяет среду аналитического источника по явному аргументу или ридеру."""
    candidate = explicit if explicit is not None else getattr(wrapped_reader, "environment", None)
    if candidate is None:
        return ConnectionEnvironment.REAL
    if isinstance(candidate, ConnectionEnvironment):
        return candidate
    try:
        return ConnectionEnvironment(str(candidate).strip().lower())
    except ValueError:
        return ConnectionEnvironment.CUSTOM


def _validate_read_only_connection(
    connection: TrustedConnection | None,
    *,
    expected_connection_ids: Iterable[str],
    required_read_permission: str,
) -> TrustedConnection | None:
    """Проверяет, что переданное аналитике подключение строго ``read_only`` и совпадает по ID."""
    if connection is None:
        return None
    if not isinstance(connection, TrustedConnection):
        raise TypeError("Ожидается экземпляр TrustedConnection.")
    if not connection.read_only:
        raise ValueError("Аналитический источник допускает только read-only подключение.")
    if any(perm.endswith(":write") for perm in connection.permissions):
        raise ValueError("Аналитическое подключение не должно содержать права на запись.")
    if connection.domain == ToolDomain.ANALYTICS and "analytics:read" not in connection.permissions:
        raise ValueError("Аналитическому подключению не хватает права analytics:read.")
    if required_read_permission not in connection.permissions and connection.domain != ToolDomain.ANALYTICS:
        raise ValueError(f"Подключению аналитического источника не хватает права {required_read_permission}.")
    allowed_ids = {validate_identifier(item, field_name="connection_id") for item in expected_connection_ids if item}
    if allowed_ids and connection.connection_id not in allowed_ids:
        raise ValueError("Идентификатор TrustedConnection не совпадает с подключением источника аналитики.")
    return connection


def _translate_analytics_error(exc: Exception) -> ToolExecutionError:
    """Преобразует ошибку аналитического источника в безопасный ``ToolExecutionError``."""
    if isinstance(exc, ToolExecutionError):
        return exc
    if isinstance(exc, AnalyticsAccessDenied):
        return InsufficientPermissionsError("Источник аналитики отклонил доступ к данным владельца.")
    if isinstance(exc, PermissionError):
        return InsufficientPermissionsError(sanitize_tool_error_message(exc))
    if isinstance(exc, (BankServiceReadError, InvestReadError, DigitalReadError)):
        return ProviderUnavailableError(sanitize_tool_error_message(exc))
    if isinstance(exc, DigitalRejectedError):
        return OperationRejectedError(sanitize_tool_error_message(exc))
    if isinstance(exc, ValueError):
        return InvalidProviderResponseError(sanitize_tool_error_message(exc))
    return ProviderUnavailableError(sanitize_tool_error_message(exc))


class _BaseAnalyticsSourceAdapter:
    """Определяет общие проверки ``read_only``, ``client_id`` и ``connection_id`` для аналитики."""

    _source_permission: str = "analytics:read"
    _default_provider_id: str = "analytics-source"
    _expected_tool_name: str = ""

    def __init__(
        self,
        *,
        connection_id: str,
        provider_id: str,
        environment: ConnectionEnvironment,
        transport: TransportKind,
        capabilities: AnalyticsSourceCapabilities,
        trusted_connection: TrustedConnection | None = None,
        origin: tuple[ConnectionRegistry, TrustedConnection] | None = None,
        allowed_connection_ids: Iterable[str] = (),
    ) -> None:
        """Инициализирует метаданные read-only источника и проверяет ``TrustedConnection``."""
        self._origin = origin
        self._connection_id = validate_identifier(connection_id, field_name="connection_id")
        self._provider_id = validate_identifier(provider_id, field_name="provider_id")
        self._environment = (
            environment if isinstance(environment, ConnectionEnvironment) else ConnectionEnvironment(environment)
        )
        self._transport = transport if isinstance(transport, TransportKind) else TransportKind(transport)
        if not isinstance(capabilities, AnalyticsSourceCapabilities) or not capabilities.read_only:
            raise ValueError("Аналитический источник обязан использовать AnalyticsSourceCapabilities(read_only=True).")
        self._capabilities = capabilities
        expected_ids = {self._connection_id, *allowed_connection_ids}
        self._trusted_connection = _validate_read_only_connection(
            trusted_connection,
            expected_connection_ids=expected_ids,
            required_read_permission=self._source_permission,
        )

    @property
    def provider_id(self) -> str:
        """Возвращает устойчивый идентификатор провайдера аналитики."""
        return self._provider_id

    @property
    def connection_id(self) -> str:
        """Возвращает устойчивый идентификатор подключения источника."""
        return self._connection_id

    @property
    def domain(self) -> ToolDomain:
        """Возвращает домен аналитики."""
        return ToolDomain.ANALYTICS

    @property
    def environment(self) -> ConnectionEnvironment:
        """Возвращает среду источника аналитики."""
        return self._environment

    @property
    def transport(self) -> TransportKind:
        """Возвращает вид транспорта источника аналитики."""
        return self._transport

    @property
    def capabilities(self) -> AnalyticsSourceCapabilities:
        """Возвращает карту возможностей источника аналитики."""
        return self._capabilities

    def _assert_read_access(self, client_id: str, *, connection_id: str | None = None) -> str:
        """Проверяет владельца, ``connection_id`` и строгое ограничение ``read_only``."""
        clean_client = validate_identifier(client_id, field_name="client_id")
        if connection_id is not None and connection_id != self._connection_id:
            raise OperationRejectedError("Запрошенное подключение не соответствует источнику аналитики.")
        if self._trusted_connection is not None:
            if not self._trusted_connection.read_only:
                raise OperationUnsupportedError("Аналитика допускает только read-only подключение.")
            if self._trusted_connection.owner_client_id != clean_client:
                raise InsufficientPermissionsError("Доступ к аналитическому источнику другого клиента запрещён.")
            if self._trusted_connection.status != ConnectionStatus.ACTIVE:
                raise ProviderUnavailableError("Подключение аналитического источника неактивно.")
        return clean_client

    def _validate_call_context(
        self, context: AdapterCallContext, client_id: str, required: tuple[str, ...] = (),
    ) -> str:
        """Проверяет ``OperationKind.READ``, владельца и ``connection_id`` при вызове через ``ToolExecutor``."""
        if context.operation_kind != OperationKind.READ:
            raise OperationUnsupportedError("Аналитические адаптеры поддерживают только операции чтения.")
        if context.connection_id != self._connection_id:
            raise OperationRejectedError("Контекст вызова относится к другому аналитическому подключению.")
        if context.caller_client_id != client_id:
            raise InsufficientPermissionsError("Идентификатор клиента в запросе не совпадает с владельцем контекста.")
        if self._origin is not None:
            registry, source = self._origin
            current = resolve_connection(
                registry, owner_client_id=client_id, domain=source.domain,
                requested_connection_id=source.connection_id, required_permissions=(self._source_permission,),
                required_capabilities=required,
            )
            if current.provider_id != source.provider_id:
                raise ProviderUnavailableError("Провайдер аналитического источника изменился.")
        return self._assert_read_access(context.caller_client_id, connection_id=context.connection_id)

    def build_trusted_connection(
        self,
        *,
        owner_client_id: str,
        read_only: bool = True,
        status: ConnectionStatus = ConnectionStatus.ACTIVE,
        safe_label: str = "",
    ) -> TrustedConnection:
        """Создаёт строго ``read_only`` подключение ``TrustedConnection`` для домена аналитики."""
        if not read_only:
            raise ValueError("Подключение аналитического источника всегда должно иметь read_only=True.")
        perms = frozenset({"analytics:read", self._source_permission})
        return TrustedConnection(
            owner_client_id=owner_client_id,
            connection_id=self._connection_id,
            provider_id=self._provider_id,
            domain=ToolDomain.ANALYTICS,
            environment=self._environment,
            transport=self._transport,
            capabilities=frozenset(extract_analytics_capability_names(self._capabilities)),
            domain_capabilities=self._capabilities,
            permissions=perms,
            read_only=True,
            status=status,
            safe_label=safe_label,
        )


class AnalyticsBankSourceAdapter(_BaseAnalyticsSourceAdapter):
    """Оборачивает банковский ``AnalyticsBankReader`` в строго read-only источник аналитики."""

    _source_permission = "bank:read"

    def __init__(
        self,
        reader: AnalyticsBankReader,
        *,
        provider_id: str | None = None,
        connection_id: str | None = None,
        environment: ConnectionEnvironment | str | None = None,
        transport: TransportKind = TransportKind.HTTP_MTLS,
        trusted_connection: TrustedConnection | None = None,
        origin: tuple[ConnectionRegistry, TrustedConnection] | None = None,
        include_history: bool = True,
    ) -> None:
        """Инициализирует read-only обёртку над ``AnalyticsBankReader`` и проверяет подключение."""
        wrapped = wrap_bank_reader(reader)
        assert wrapped is not None
        self._reader = wrapped
        resolved_conn = connection_id or wrapped.connection_id
        resolved_provider = provider_id or wrapped.provider_id or "analytics-bank"
        resolved_env = _resolve_source_environment(environment, wrapped)
        raw_conn_id = getattr(reader, "connection_id", "")
        super().__init__(
            connection_id=resolved_conn,
            provider_id=resolved_provider,
            environment=resolved_env,
            transport=transport,
            capabilities=AnalyticsSourceCapabilities(
                supports_bank_snapshot=True,
                supports_history=include_history,
                read_only=True,
            ),
            trusted_connection=trusted_connection,
            origin=origin,
            allowed_connection_ids=(wrapped.connection_id, raw_conn_id),
        )

    def get_accounts(self, client_id: str) -> tuple[BankAccount, ...]:
        """Возвращает счета указанного клиента только после проверки владельца и ``read_only``."""
        clean_client = self._assert_read_access(client_id)
        return self._reader.get_accounts(clean_client)

    def get_transactions(self, account_id: str) -> tuple[BankTransaction, ...]:
        """Возвращает транзакции счёта без текстовых описаний."""
        return self._reader.get_transactions(account_id)

    def get_client_transactions(self, client_id: str, account_id: str) -> tuple[BankTransaction, ...]:
        """Возвращает транзакции подтверждённого счёта с проверкой владельца."""
        clean_client = self._assert_read_access(client_id)
        return self._reader.get_client_transactions(clean_client, account_id)

    def execute(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        """Формирует ``bank_snapshot`` строго в режиме чтения."""
        if context.tool_name != "bank_snapshot":
            raise ToolNotFoundError(f"Источник банковской аналитики не поддерживает '{context.tool_name}'.")
        assert isinstance(payload, AnalyticsSnapshotInput)
        clean_client = self._validate_call_context(
            context, payload.client_id,
            ("supports_accounts", "supports_transactions") if payload.include_history else ("supports_accounts",),
        )
        try:
            snap = fetch_bank_snapshot(
                self._reader,
                clean_client,
                include_history=payload.include_history and self._capabilities.supports_history,
                now_utc=payload.now_utc or context.now,
            )
        except Exception as exc:
            raise _translate_analytics_error(exc) from None

        data = {
            "domain": "bank",
            "connection_id": self._connection_id,
            "provider_id": self._provider_id,
            "environment": self._environment.value,
            "accounts": snap.payload.get("accounts", []),
            "transactions": snap.payload.get("transactions", []),
            "history_from": snap.history_from,
            "history_to": snap.history_to,
            "gaps": snap.gaps,
        }
        return AdapterResponse(
            data=data,
            lifecycle_state=OperationLifecycleState.COMPLETED,
            is_partial=bool(snap.gaps),
            freshness="live",
        )


class AnalyticsInvestSourceAdapter(_BaseAnalyticsSourceAdapter):
    """Оборачивает ``AnalyticsInvestReader`` и ``InvestStore`` в строго read-only источник."""

    _source_permission = "invest:read"

    def __init__(
        self,
        reader: AnalyticsInvestReader,
        *,
        invest_store: InvestStore | None = None,
        provider_id: str | None = None,
        connection_id: str | None = None,
        environment: ConnectionEnvironment | str | None = None,
        transport: TransportKind = TransportKind.HTTP_MTLS,
        trusted_connection: TrustedConnection | None = None,
        origin: tuple[ConnectionRegistry, TrustedConnection] | None = None,
    ) -> None:
        """Инициализирует read-only обёртку над ``AnalyticsInvestReader``."""
        wrapped = wrap_invest_reader(reader, invest_store=invest_store)
        assert wrapped is not None
        self._reader = wrapped
        resolved_conn = connection_id or wrapped.connection_id
        resolved_provider = provider_id or wrapped.provider_id or "analytics-invest"
        resolved_env = _resolve_source_environment(environment, wrapped)
        super().__init__(
            connection_id=resolved_conn,
            provider_id=resolved_provider,
            environment=resolved_env,
            transport=transport,
            capabilities=AnalyticsSourceCapabilities(
                supports_invest_snapshot=True,
                supports_history=False,
                read_only=True,
            ),
            trusted_connection=trusted_connection,
            origin=origin,
            allowed_connection_ids=(wrapped.connection_id,),
        )

    def get_portfolio(self, client_id: str) -> dict[str, list[dict[str, Any]]]:
        """Читает инвестиционный портфель владельца с проверкой доступа."""
        clean_client = self._assert_read_access(client_id)
        return self._reader.get_portfolio(clean_client)

    def get_local_state(self, client_id: str) -> dict[str, Any]:
        """Читает локальные стратегии и заявки владельца без права мутаций."""
        clean_client = self._assert_read_access(client_id)
        return self._reader.get_local_state(clean_client)

    def execute(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        """Формирует ``invest_snapshot`` строго в режиме чтения."""
        if context.tool_name != "invest_snapshot":
            raise ToolNotFoundError(f"Источник инвестиционной аналитики не поддерживает '{context.tool_name}'.")
        assert isinstance(payload, AnalyticsSnapshotInput)
        clean_client = self._validate_call_context(
            context, payload.client_id,
            ("supports_portfolio",),
        )
        try:
            snap = fetch_invest_snapshot(
                self._reader,
                clean_client,
                include_history=payload.include_history,
                now_utc=payload.now_utc or context.now,
            )
        except Exception as exc:
            raise _translate_analytics_error(exc) from None

        has_local_state = "local_state" in snap.payload
        local_state = snap.payload.get("local_state") or {}
        data = {
            "domain": "invest",
            "connection_id": self._connection_id,
            "provider_id": self._provider_id,
            "environment": self._environment.value,
            "deposits": snap.payload.get("deposits", []),
            "savings_accounts": snap.payload.get("savings_accounts", []),
            "broker_accounts": snap.payload.get("broker_accounts", []),
            "positions": snap.payload.get("positions", []),
            "strategies": local_state.get("strategies", []),
            "orders": local_state.get("orders", []),
            "local_state_available": has_local_state,
            "history_from": snap.history_from,
            "history_to": snap.history_to,
            "gaps": snap.gaps,
        }
        return AdapterResponse(
            data=data,
            lifecycle_state=OperationLifecycleState.COMPLETED,
            is_partial=bool(snap.gaps),
            freshness="live",
        )


class AnalyticsDigitalSourceAdapter(_BaseAnalyticsSourceAdapter):
    """Оборачивает ``AnalyticsDigitalReader`` в строго read-only источник цифрового рубля."""

    _source_permission = "digital:read"

    def __init__(
        self,
        reader: AnalyticsDigitalReader,
        *,
        provider_id: str | None = None,
        connection_id: str | None = None,
        environment: ConnectionEnvironment | str | None = None,
        transport: TransportKind = TransportKind.HTTP_MTLS,
        trusted_connection: TrustedConnection | None = None,
        origin: tuple[ConnectionRegistry, TrustedConnection] | None = None,
        include_history: bool = True,
    ) -> None:
        """Инициализирует read-only обёртку над ``AnalyticsDigitalReader``."""
        wrapped = wrap_digital_reader(reader)
        assert wrapped is not None
        self._reader = wrapped
        resolved_conn = connection_id or wrapped.connection_id
        resolved_provider = provider_id or wrapped.provider_id or "analytics-digital"
        resolved_env = _resolve_source_environment(environment, wrapped)
        super().__init__(
            connection_id=resolved_conn,
            provider_id=resolved_provider,
            environment=resolved_env,
            transport=transport,
            capabilities=AnalyticsSourceCapabilities(
                supports_digital_snapshot=True,
                supports_history=include_history,
                supports_settlement_verification=True,
                read_only=True,
            ),
            trusted_connection=trusted_connection,
            origin=origin,
            allowed_connection_ids=(wrapped.connection_id,),
        )

    def get_wallet(self, client_id: str) -> dict[str, Any]:
        """Читает кошелёк владельца с проверкой ``read_only`` и маскированием номера."""
        clean_client = self._assert_read_access(client_id)
        return self._reader.get_wallet(clean_client)

    def get_transactions(self, wallet_id: str) -> list[dict[str, Any]]:
        """Читает транзакции кошелька без подписей."""
        return self._reader.get_transactions(wallet_id)

    def get_client_transactions(self, client_id: str, wallet_id: str) -> list[dict[str, Any]]:
        """Читает транзакции цифрового кошелька с проверкой владельца."""
        clean_client = self._assert_read_access(client_id)
        return self._reader.get_client_transactions(clean_client, wallet_id)

    def get_smart_contracts(self, wallet_id: str) -> list[dict[str, Any]]:
        """Читает смарт-контракты кошелька без кода DSL."""
        return self._reader.get_smart_contracts(wallet_id)

    def get_contract_settlement(
        self,
        contract: dict[str, Any],
        *,
        require_local_hash: bool = False,
    ) -> dict[str, Any] | None:
        """Читает подтверждённый итог расчёта смарт-контракта."""
        return self._reader.get_contract_settlement(contract, require_local_hash=require_local_hash)

    def execute(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        """Формирует ``digital_snapshot`` строго в режиме чтения."""
        if context.tool_name != "digital_snapshot":
            raise ToolNotFoundError(f"Источник аналитики цифрового рубля не поддерживает '{context.tool_name}'.")
        assert isinstance(payload, AnalyticsSnapshotInput)
        clean_client = self._validate_call_context(
            context, payload.client_id,
            ("supports_wallet", "supports_smart_contracts"),
        )
        try:
            snap = fetch_digital_snapshot(
                self._reader,
                clean_client,
                include_history=payload.include_history and self._capabilities.supports_history,
                now_utc=payload.now_utc or context.now,
            )
        except Exception as exc:
            raise _translate_analytics_error(exc) from None

        data = {
            "domain": "digital",
            "connection_id": self._connection_id,
            "provider_id": self._provider_id,
            "environment": self._environment.value,
            "wallet": snap.payload.get("wallet"),
            "smart_contracts": snap.payload.get("smart_contracts", []),
            "transactions": snap.payload.get("transactions", []),
            "smart_contracts_available": "smart_contracts" in snap.payload,
            "transactions_available": "transactions" in snap.payload,
            "history_from": snap.history_from,
            "history_to": snap.history_to,
            "gaps": snap.gaps,
        }
        return AdapterResponse(
            data=data,
            lifecycle_state=OperationLifecycleState.COMPLETED,
            is_partial=bool(snap.gaps),
            freshness="live",
        )


class AnalyticsSnapshotStoreAdapter(_BaseAnalyticsSourceAdapter):
    """Предоставляет read-only доступ к сохранённым зашифрованным снимкам ``AnalyticsStore``."""

    _source_permission = "analytics:read"

    def __init__(
        self,
        store: AnalyticsStore,
        *,
        provider_id: str = "analytics-snapshot-store",
        connection_id: str = "analytics-store:v1",
        environment: ConnectionEnvironment = ConnectionEnvironment.LOCAL,
        trusted_connection: TrustedConnection | None = None,
    ) -> None:
        """Инициализирует адаптер чтения сохранённых аналитических снимков."""
        self._store = store
        super().__init__(
            connection_id=connection_id,
            provider_id=provider_id,
            environment=environment,
            transport=TransportKind.LOCAL_POSTGRES,
            capabilities=AnalyticsSourceCapabilities(
                supports_stored_snapshots=True,
                supports_history=True,
                read_only=True,
            ),
            trusted_connection=trusted_connection,
        )

    def execute(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        """Читает сохранённые зашифрованные снимки аналитики только для владельца."""
        if context.tool_name != "stored_snapshots":
            raise ToolNotFoundError(f"Адаптер снимков аналитики не поддерживает '{context.tool_name}'.")
        assert isinstance(payload, StoredSnapshotsInput)
        clean_client = self._validate_call_context(context, payload.client_id)

        sources: tuple[AnalyticsDomain, ...] = (
            (payload.source,) if payload.source is not None else ALL_ANALYTICS_DOMAINS
        )
        snapshots: list[dict[str, Any]] = []
        try:
            for src in sources:
                if payload.latest_only:
                    item = self._store.get_latest_snapshot(
                        client_id=clean_client,
                        source=src,
                        connection_id=payload.source_connection_id,
                    )
                    if item is not None:
                        snapshots.append(item)
                else:
                    items = self._store.list_snapshots(
                        client_id=clean_client,
                        source=src,
                        connection_id=payload.source_connection_id,
                    )
                    snapshots.extend(items)
        except Exception as exc:
            raise _translate_analytics_error(exc) from None

        return AdapterResponse(
            data={"snapshots": snapshots},
            lifecycle_state=OperationLifecycleState.COMPLETED,
            freshness="snapshot",
            untrusted_external_data=False,
        )


__all__ = [
    "AnalyticsBankSourceAdapter",
    "AnalyticsDigitalSourceAdapter",
    "AnalyticsInvestSourceAdapter",
    "AnalyticsSnapshotStoreAdapter",
]
