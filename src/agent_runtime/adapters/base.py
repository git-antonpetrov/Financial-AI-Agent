"""Определяет базовый протокол адаптера провайдера и контракты будущих транспортов."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Protocol, runtime_checkable

from pydantic import BaseModel

from ..tools.connections import ConnectionEnvironment, ConnectionStatus, TransportKind, TrustedConnection
from ..tools.contracts import ToolDomain
from ..tools.executor import AdapterCallContext, AdapterResponse


@runtime_checkable
class ProviderAdapter(Protocol):
    """Определяет единый контракт адаптера финансового или аналитического провайдера."""

    @property
    def provider_id(self) -> str:
        """Возвращает устойчивый идентификатор провайдера."""

    @property
    def connection_id(self) -> str:
        """Возвращает устойчивый идентификатор подключения."""

    @property
    def domain(self) -> ToolDomain:
        """Возвращает целевой финансовый домен адаптера."""

    @property
    def environment(self) -> ConnectionEnvironment:
        """Возвращает среду подключения провайдера."""

    @property
    def transport(self) -> TransportKind:
        """Возвращает вид используемого транспорта."""

    @property
    def capabilities(self) -> object:
        """Возвращает карту поддерживаемых возможностей провайдера."""

    def build_trusted_connection(
        self,
        *,
        owner_client_id: str,
        read_only: bool = False,
        status: ConnectionStatus = ConnectionStatus.ACTIVE,
        safe_label: str = "",
    ) -> TrustedConnection:
        """Создаёт доверенное описание подключения ``TrustedConnection`` без секретов."""

    def execute(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        """Исполняет одну типизированную операцию по проверенному контексту вызова."""


@runtime_checkable
class OfficialApiProviderContract(Protocol):
    """Определяет контракт будущего коннектора официального банковского или брокерского API."""

    @property
    def provider_id(self) -> str:
        """Возвращает устойчивый идентификатор официального провайдера."""

    @property
    def connection_id(self) -> str:
        """Возвращает идентификатор привязанного подключения владельца."""

    @property
    def domain(self) -> ToolDomain:
        """Возвращает домен официального API."""

    @property
    def environment(self) -> ConnectionEnvironment:
        """Возвращает среду (боевую или песочницу) официального API."""

    @property
    def supported_auth_schemes(self) -> tuple[str, ...]:
        """Возвращает поддерживаемые схемы аутентификации (например ``oauth2_mtls``)."""

    def get_connection_status(self, *, owner_client_id: str) -> ConnectionStatus:
        """Возвращает статус токенизированной сессии провайдера без раскрытия учётных секретов."""

    def list_declared_capabilities(self) -> Mapping[str, bool]:
        """Возвращает карту возможностей, подтверждённых официальным API."""

    def execute_operation(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        """Выполняет типизированную операцию официального API с проверкой идемпотентности и квитанций."""


@runtime_checkable
class McpProviderContract(Protocol):
    """Определяет типизированный контракт MCP-провайдера, ограниченного каталогом ``ToolSpec``."""

    @property
    def server_id(self) -> str:
        """Возвращает идентификатор доверенного MCP-сервера."""

    @property
    def connection_id(self) -> str:
        """Возвращает идентификатор подключения MCP-сервера."""

    @property
    def domain(self) -> ToolDomain:
        """Возвращает разрешённый финансовый домен сервера."""

    @property
    def allowed_tool_ids(self) -> tuple[str, ...]:
        """Возвращает фиксированный белый список разрешённых ``tool_id`` без динамической регистрации."""

    def list_declared_capabilities(self) -> Mapping[str, bool]:
        """Возвращает безопасную карту поддерживаемых возможностей сервера."""

    def call_registered_tool(
        self,
        tool_id: str,
        payload: BaseModel,
        *,
        context: AdapterCallContext,
    ) -> AdapterResponse:
        """Вызывает только заранее разрешённый инструмент со строгим контрактом аргументов."""


@runtime_checkable
class BrowserExecutorContract(Protocol):
    """Определяет контракт управляемого браузерного исполнителя для недоступных по API сценариев."""

    @property
    def executor_id(self) -> str:
        """Возвращает идентификатор изолированного браузерного исполнителя."""

    @property
    def connection_id(self) -> str:
        """Возвращает идентификатор привязанной браузерной сессии."""

    @property
    def allowed_origins(self) -> tuple[str, ...]:
        """Возвращает строгий белый список HTTPS-доменов для навигации."""

    def get_session_status(self, *, owner_client_id: str) -> ConnectionStatus:
        """Проверяет актуальность и авторизованность изолированной браузерной сессии."""

    def execute_confirmed_action(
        self,
        action_name: str,
        payload: BaseModel,
        *,
        context: AdapterCallContext,
    ) -> AdapterResponse:
        """Выполняет подтверждённое действие в пределах allowlist с возвратом структурированного результата."""


__all__ = [
    "AdapterCallContext",
    "AdapterResponse",
    "BrowserExecutorContract",
    "McpProviderContract",
    "OfficialApiProviderContract",
    "ProviderAdapter",
]
