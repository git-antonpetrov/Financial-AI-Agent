"""Собирает единый контекст реестров инструментов, подключений и адаптеров рантайма."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
import os
from typing import Any

from ..analytics.store import AnalyticsStore
from ..bank.http import HttpBankClient
from ..bank.models import BankService
from ..digital.http import HttpDigitalClient
from ..digital.models import DigitalAdapterCapabilities, DigitalService
from ..invest.http import HttpInvestClient
from ..invest.models import InvestService, TradingAdapter
from ..invest.store import InvestStore
from ..privacy.engine import PrivacyEngine
from ..shared.models import validate_identifier
from ..tools.capabilities import InvestAdapterCapabilities, is_read_only_capabilities
from ..tools.connections import ConnectionEnvironment, ConnectionRegistry, TransportKind
from ..tools.executor import AdapterRegistry, ToolExecutor
from ..tools.registry import ToolRegistry, build_default_tool_registry
from .analytics import (
    AnalyticsBankSourceAdapter,
    AnalyticsDigitalSourceAdapter,
    AnalyticsInvestSourceAdapter,
    AnalyticsSnapshotStoreAdapter,
)
from .bank import BankProviderAdapter
from .digital import DigitalProviderAdapter
from .invest import InvestProviderAdapter, PaperInvestTradingAdapter, _default_capabilities

_CLIENT_ID_ENV = "AGENT_RUNTIME_CLIENT_ID"
_DEFAULT_OWNER_CLIENT_ID = "default-client"
_INVEST_PAPER_ENABLED_ENV = "AGENT_RUNTIME_INVEST_PAPER_ENABLED"
_RAG_PROVIDER_ENV = "AGENT_RUNTIME_RAG_PROVIDER"
_BANK_READ_ONLY_ENV = "AGENT_RUNTIME_BANK_READ_ONLY"
_INVEST_READ_ONLY_ENV = "AGENT_RUNTIME_INVEST_READ_ONLY"
_DIGITAL_READ_ONLY_ENV = "AGENT_RUNTIME_DIGITAL_READ_ONLY"

_BOOL_TRUE = frozenset({"true", "1", "yes", "on"})
_BOOL_FALSE = frozenset({"false", "0", "no", "off"})
_DISABLED_PROVIDERS = frozenset({"none", "disabled"})
_RAG_SUPPORTED_PROVIDERS = frozenset({"http", "http_mtls", "admin"})


@dataclass(frozen=True, slots=True)
class RuntimeToolContext:
    """Хранит собранные реестры, исполнитель инструментов и зарегистрированные адаптеры."""

    owner_client_id: str
    tool_registry: ToolRegistry
    connection_registry: ConnectionRegistry
    adapter_registry: AdapterRegistry
    tool_executor: ToolExecutor
    bank_adapter: BankProviderAdapter | None = None
    invest_adapter: InvestProviderAdapter | None = None
    paper_trading_adapter: PaperInvestTradingAdapter | None = None
    digital_adapter: DigitalProviderAdapter | None = None
    analytics_bank_adapter: AnalyticsBankSourceAdapter | None = None
    analytics_invest_adapter: AnalyticsInvestSourceAdapter | None = None
    analytics_digital_adapter: AnalyticsDigitalSourceAdapter | None = None
    analytics_store_adapter: AnalyticsSnapshotStoreAdapter | None = None


def parse_optional_bool_env(
    env_name: str,
    *,
    default: bool | None = None,
    environ: Mapping[str, str] | None = None,
) -> bool | None:
    """Разбирает необязательную логическую переменную окружения.

    Аргументы:
        env_name: Имя переменной окружения.
        default: Значение при отсутствии или пустом значении переменной.
        environ: Необязательное отображение окружения для изолированной проверки.

    Возвращает:
        ``True``, ``False`` или ``default``.

    Вызывает:
        ValueError: Значение переменной задано в недопустимом формате.
    """
    source = os.environ if environ is None else environ
    raw = source.get(env_name)
    if raw is None or not raw.strip():
        return default
    normalized = raw.strip().lower()
    if normalized in _BOOL_TRUE:
        return True
    if normalized in _BOOL_FALSE:
        return False
    raise ValueError(f"Некорректное логическое значение для переменной {env_name}.")


def resolve_owner_client_id(
    client_id: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Определяет владельца для регистрации доверенных подключений в ``ConnectionRegistry``.

    Аргументы:
        client_id: Явный идентификатор клиента от вызывающей стороны или ``None``.
        environ: Необязательное отображение окружения процесса.

    Возвращает:
        Проверенный идентификатор владельца подключений.

    Вызывает:
        ValueError: Переданный или заданный в окружении идентификатор некорректен.
    """
    if client_id is not None:
        return validate_identifier(client_id, field_name="client_id")
    source = os.environ if environ is None else environ
    env_client = source.get(_CLIENT_ID_ENV, "").strip()
    if env_client:
        return validate_identifier(env_client, field_name=_CLIENT_ID_ENV)
    return _DEFAULT_OWNER_CLIENT_ID


def resolve_rag_search(
    from_env_fn: Callable[[], Any],
    *,
    environ: Mapping[str, str] | None = None,
) -> Any | None:
    """Разбирает настройки провайдера RAG с различением отключения и ошибки конфигурации.

    Аргументы:
        from_env_fn: Фабрика чтения клиента поиска из окружения (например ``HttpRagSearch.from_env``).
        environ: Необязательное отображение окружения процесса.

    Возвращает:
        Экземпляр клиента поиска или ``None``, если провайдер не настроен либо отключён.

    Вызывает:
        ValueError: Задан неизвестный провайдер либо неполная/ошибочная конфигурация.
    """
    source = os.environ if environ is None else environ
    provider = source.get(_RAG_PROVIDER_ENV, "").strip().lower()
    if provider in _DISABLED_PROVIDERS:
        return None
    if provider and provider not in _RAG_SUPPORTED_PROVIDERS:
        raise ValueError("Неизвестный провайдер поиска.")
    client = from_env_fn()
    if provider and client is None:
        raise ValueError("Для поиска задай адрес, CA, клиентский сертификат и ключ, сертификат подписи сервера.")
    return client


def resolve_invest_paper_enabled(
    *,
    has_invest_service: bool,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """Определяет, требуется ли локальный ``PaperTradingAdapter``.

    Аргументы:
        has_invest_service: Настроен ли основной инвестиционный провайдер.
        environ: Необязательное отображение окружения процесса.

    Возвращает:
        ``True``, если учебный торговый адаптер должен быть подключён.

    Вызывает:
        ValueError: Флаг ``AGENT_RUNTIME_INVEST_PAPER_ENABLED`` имеет некорректное значение.
    """
    flag = parse_optional_bool_env(_INVEST_PAPER_ENABLED_ENV, default=None, environ=environ)
    if has_invest_service:
        return True if flag is None else flag
    return bool(flag is True)


def _resolve_connection_environment(
    service: Any,
    *,
    default: ConnectionEnvironment = ConnectionEnvironment.SIMULATION,
) -> ConnectionEnvironment:
    """Безопасно извлекает среду подключения из сервиса или его карты возможностей."""
    if service is None:
        return default
    raw = getattr(service, "environment", None)
    if raw is None:
        raw = getattr(getattr(service, "capabilities", None), "environment", None)
    if isinstance(raw, ConnectionEnvironment):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return ConnectionEnvironment(raw.strip().lower())
        except ValueError:
            return ConnectionEnvironment.CUSTOM
    return default


def _resolve_invest_capabilities(
    service: InvestService | None,
    trading: TradingAdapter | None,
    store: InvestStore | None,
    *,
    read_only: bool,
) -> InvestAdapterCapabilities:
    """Формирует итоговую карту инвестиционных возможностей с учётом ``read_only`` и торговли."""
    raw_caps = getattr(service, "capabilities", None) if service is not None else None
    if isinstance(raw_caps, InvestAdapterCapabilities):
        updates: dict[str, Any] = {}
        if read_only or raw_caps.read_only:
            updates["read_only"] = True
        if trading is None:
            updates.update(
                supports_quote=False,
                supports_create_order=False,
                supports_cancel_order=False,
                supports_reconcile_order=False,
                supported_instruments=(),
            )
        elif not raw_caps.supported_instruments:
            instruments = tuple(getattr(trading, "supported_instruments", ()))
            if instruments:
                updates["supported_instruments"] = instruments
        return replace(raw_caps, **updates) if updates else raw_caps

    caps = _default_capabilities(service, trading, store, close_broker_supported=False)
    if read_only:
        return replace(caps, read_only=True)
    return caps


def _build_bank_adapter(bank_service: BankService | BankProviderAdapter) -> BankProviderAdapter:
    """Создаёт или возвращает готовый ``BankProviderAdapter`` для банковского сервиса."""
    if isinstance(bank_service, BankProviderAdapter):
        return bank_service
    env = _resolve_connection_environment(bank_service, default=ConnectionEnvironment.SIMULATION)
    provider_id = "simulation-bank" if env == ConnectionEnvironment.SIMULATION else "bank-service"
    transport = TransportKind.HTTP_MTLS if isinstance(bank_service, HttpBankClient) else TransportKind.LOCAL_SQLITE
    raw_currencies = getattr(bank_service, "supported_currencies", None)
    if isinstance(bank_service, HttpBankClient):
        supported_currencies: tuple[str, ...] = ("RUB",)
    elif raw_currencies is not None:
        supported_currencies = tuple(raw_currencies)
    else:
        supported_currencies = ()
    return BankProviderAdapter(
        bank_service,
        provider_id=provider_id,
        transport=transport,
        supported_currencies=supported_currencies,
    )


def build_runtime_tool_context(
    *,
    owner_client_id: str,
    privacy_engine: PrivacyEngine | None = None,
    bank_service: BankService | BankProviderAdapter | None = None,
    invest_service: InvestService | None = None,
    trading: TradingAdapter | None = None,
    invest_store: InvestStore | None = None,
    digital_service: DigitalService | None = None,
    analytics_store: AnalyticsStore | None = None,
    bank_read_only: bool = False,
    invest_read_only: bool = False,
    digital_read_only: bool = False,
    environ: Mapping[str, str] | None = None,
) -> RuntimeToolContext:
    """Собирает замороженный ``ToolRegistry``, ``ConnectionRegistry``, ``AdapterRegistry`` и ``ToolExecutor``.

    Аргументы:
        owner_client_id: Доверенный идентификатор владельца подключений.
        privacy_engine: Общий движок защиты ПДн и секретов.
        bank_service: Банковский сервис или адаптер при наличии.
        invest_service: Инвестиционный сервис при наличии.
        trading: Торговый адаптер при наличии.
        invest_store: Хранилище инвестиционных операций и стратегий.
        digital_service: Сервис цифрового рубля при наличии.
        analytics_store: Хранилище аналитических снимков при наличии.
        bank_read_only: Принудительный режим только чтения для банковского подключения.
        invest_read_only: Принудительный режим только чтения для инвестиционных подключений.
        digital_read_only: Принудительный режим только чтения для подключения цифрового рубля.
        environ: Необязательное отображение окружения для чтения ``*_READ_ONLY`` опций.

    Возвращает:
        Собранный ``RuntimeToolContext`` со всеми зарегистрированными подключениями и адаптерами.

    Вызывает:
        ValueError: Некорректный идентификатор владельца или опция окружения.
    """
    clean_owner = validate_identifier(owner_client_id, field_name="owner_client_id")
    env_bank_ro = bool(parse_optional_bool_env(_BANK_READ_ONLY_ENV, default=False, environ=environ))
    env_invest_ro = bool(parse_optional_bool_env(_INVEST_READ_ONLY_ENV, default=False, environ=environ))
    env_digital_ro = bool(parse_optional_bool_env(_DIGITAL_READ_ONLY_ENV, default=False, environ=environ))

    effective_bank_ro = bank_read_only or env_bank_ro
    effective_invest_ro = invest_read_only or env_invest_ro
    effective_digital_ro = digital_read_only or env_digital_ro

    tool_registry = build_default_tool_registry(freeze=True)
    connection_registry = ConnectionRegistry()
    adapter_registry = AdapterRegistry()
    tool_executor = ToolExecutor(
        tool_registry,
        connection_registry,
        adapter_registry,
        privacy_engine=privacy_engine,
    )

    bank_adapter: BankProviderAdapter | None = None
    if bank_service is not None:
        bank_adapter = _build_bank_adapter(bank_service)
        resolved_bank_ro = effective_bank_ro or is_read_only_capabilities(bank_adapter.capabilities)
        bank_origin = connection_registry.register(
            bank_adapter.build_trusted_connection(
                owner_client_id=clean_owner,
                read_only=resolved_bank_ro,
            )
        )
        adapter_registry.register(bank_adapter)

    invest_adapter: InvestProviderAdapter | None = None
    paper_trading_adapter: PaperInvestTradingAdapter | None = None
    if invest_service is not None or trading is not None:
        invest_env = _resolve_connection_environment(
            invest_service,
            default=ConnectionEnvironment.SIMULATION if invest_service is not None else ConnectionEnvironment.LOCAL,
        )
        invest_caps = _resolve_invest_capabilities(
            invest_service,
            trading,
            invest_store,
            read_only=effective_invest_ro,
        )
        resolved_invest_ro = effective_invest_ro or invest_caps.read_only
        if invest_service is not None:
            invest_provider = (
                "simulation-invest" if invest_env == ConnectionEnvironment.SIMULATION else "invest-provider"
            )
            invest_transport = (
                TransportKind.HTTP_MTLS if isinstance(invest_service, HttpInvestClient) else TransportKind.LOCAL_SQLITE
            )
            invest_adapter = InvestProviderAdapter(
                service=invest_service,
                trading=trading,
                store=invest_store,
                provider_id=invest_provider,
                environment=invest_env,
                transport=invest_transport,
                capabilities=invest_caps,
            )
            invest_origin = connection_registry.register(
                invest_adapter.build_trusted_connection(
                    owner_client_id=clean_owner,
                    read_only=resolved_invest_ro,
                )
            )
            adapter_registry.register(invest_adapter)

        if trading is not None and (invest_adapter is None or trading.connection_id != invest_adapter.connection_id):
            paper_trading_adapter = PaperInvestTradingAdapter(
                trading,
                store=invest_store,
                connection_id=trading.connection_id,
                environment=ConnectionEnvironment.SIMULATION,
                capabilities=_resolve_invest_capabilities(
                    None, trading, invest_store, read_only=resolved_invest_ro,
                ),
            )
            connection_registry.register(
                paper_trading_adapter.build_trusted_connection(
                    owner_client_id=clean_owner,
                    read_only=resolved_invest_ro,
                )
            )
            adapter_registry.register(paper_trading_adapter)
            if invest_adapter is None:
                invest_adapter = paper_trading_adapter

    digital_adapter: DigitalProviderAdapter | None = None
    if digital_service is not None:
        digital_env = _resolve_connection_environment(digital_service, default=ConnectionEnvironment.SIMULATION)
        raw_digital_caps = getattr(digital_service, "capabilities", None)
        if isinstance(raw_digital_caps, DigitalAdapterCapabilities):
            digital_caps = (
                replace(raw_digital_caps, read_only=True)
                if effective_digital_ro and not raw_digital_caps.read_only
                else raw_digital_caps
            )
        else:
            digital_caps = DigitalAdapterCapabilities(read_only=effective_digital_ro)
        resolved_digital_ro = effective_digital_ro or is_read_only_capabilities(digital_caps)
        digital_provider = (
            "simulation-digital" if digital_env == ConnectionEnvironment.SIMULATION else "digital-provider"
        )
        digital_transport = (
            TransportKind.HTTP_MTLS if isinstance(digital_service, HttpDigitalClient) else TransportKind.LOCAL_SQLITE
        )
        digital_adapter = DigitalProviderAdapter(
            digital_service,
            provider_id=digital_provider,
            environment=digital_env,
            transport=digital_transport,
            capabilities=digital_caps,
        )
        digital_origin = connection_registry.register(
            digital_adapter.build_trusted_connection(
                owner_client_id=clean_owner,
                read_only=resolved_digital_ro,
            )
        )
        adapter_registry.register(digital_adapter)

    analytics_bank_adapter: AnalyticsBankSourceAdapter | None = None
    analytics_invest_adapter: AnalyticsInvestSourceAdapter | None = None
    analytics_digital_adapter: AnalyticsDigitalSourceAdapter | None = None
    analytics_store_adapter: AnalyticsSnapshotStoreAdapter | None = None

    if analytics_store is not None:
        analytics_store_adapter = AnalyticsSnapshotStoreAdapter(analytics_store)
        connection_registry.register(
            analytics_store_adapter.build_trusted_connection(owner_client_id=clean_owner, read_only=True)
        )
        adapter_registry.register(analytics_store_adapter)

        if bank_adapter is not None:
            raw_bank = bank_adapter.service
            analytics_bank_adapter = AnalyticsBankSourceAdapter(
                raw_bank,  # type: ignore[arg-type]
                origin=(connection_registry, bank_origin),
                transport=(
                    TransportKind.HTTP_MTLS if isinstance(raw_bank, HttpBankClient) else TransportKind.LOCAL_SQLITE
                ),
            )
            connection_registry.register(
                analytics_bank_adapter.build_trusted_connection(owner_client_id=clean_owner, read_only=True)
            )
            adapter_registry.register(analytics_bank_adapter)

        if invest_service is not None:
            analytics_invest_adapter = AnalyticsInvestSourceAdapter(
                invest_service,  # type: ignore[arg-type]
                invest_store=invest_store,
                origin=(connection_registry, invest_origin),
                transport=(
                    TransportKind.HTTP_MTLS
                    if isinstance(invest_service, HttpInvestClient)
                    else TransportKind.LOCAL_SQLITE
                ),
            )
            connection_registry.register(
                analytics_invest_adapter.build_trusted_connection(owner_client_id=clean_owner, read_only=True)
            )
            adapter_registry.register(analytics_invest_adapter)

        if digital_service is not None:
            analytics_digital_adapter = AnalyticsDigitalSourceAdapter(
                digital_service,  # type: ignore[arg-type]
                origin=(connection_registry, digital_origin),
                transport=(
                    TransportKind.HTTP_MTLS
                    if isinstance(digital_service, HttpDigitalClient)
                    else TransportKind.LOCAL_SQLITE
                ),
            )
            connection_registry.register(
                analytics_digital_adapter.build_trusted_connection(owner_client_id=clean_owner, read_only=True)
            )
            adapter_registry.register(analytics_digital_adapter)

    return RuntimeToolContext(
        owner_client_id=clean_owner,
        tool_registry=tool_registry,
        connection_registry=connection_registry,
        adapter_registry=adapter_registry,
        tool_executor=tool_executor,
        bank_adapter=bank_adapter,
        invest_adapter=invest_adapter,
        paper_trading_adapter=paper_trading_adapter,
        digital_adapter=digital_adapter,
        analytics_bank_adapter=analytics_bank_adapter,
        analytics_invest_adapter=analytics_invest_adapter,
        analytics_digital_adapter=analytics_digital_adapter,
        analytics_store_adapter=analytics_store_adapter,
    )


__all__ = [
    "RuntimeToolContext",
    "build_runtime_tool_context",
    "parse_optional_bool_env",
    "resolve_invest_paper_enabled",
    "resolve_owner_client_id",
    "resolve_rag_search",
]
