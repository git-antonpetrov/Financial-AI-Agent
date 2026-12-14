"""Собирает изолированный Supervisor для одного задания внутреннего сервиса или CLI."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import asdict
import logging
import os
from pathlib import Path
from typing import Any

from .adapters.wiring import (
    RuntimeToolContext,
    build_runtime_tool_context,
    resolve_invest_paper_enabled,
    resolve_owner_client_id,
    resolve_rag_search,
)
from .analytics.graph import AnalyticsRuntime
from .analytics.models import AnalyticsModel
from .analytics.store import AnalyticsStore
from .bank.http import HttpBankClient
from .bank.store import SqliteBankOperationStore
from .digital.graph import DigitalRuntime
from .digital.http import HttpDigitalClient
from .digital.models import DigitalService
from .digital.store import DigitalStore
from .dynamic import DynamicRuntime
from .external import ExternalGateway
from .invest.graph import InvestRuntime
from .invest.http import HttpInvestClient
from .invest.models import InvestService, TradingAdapter
from .invest.store import InvestStore
from .invest.trading import PaperTradingAdapter
from .privacy import PrivacyEngine, PrivacyKeyError, PrivacyKeyring, PrivacyLogFilter, StateCipher
from .rag.http import HttpRagSearch
from .shared.sqlite_checkpointer import SqliteCheckpointSaver
from .shared.vertex import VertexModel, VertexModelConfig
from .supervisor import Supervisor

_STATE_DB_ENV = "AGENT_RUNTIME_STATE_DB"
_PRIVACY_KEY_FILE_ENV = "AGENT_RUNTIME_PRIVACY_KEY_FILE"
_RUNTIME_LOGGERS: tuple[str, ...] = (
    "",
    "src.agent_runtime",
    "agent_runtime",
    "uvicorn",
    "uvicorn.error",
    "uvicorn.access",
    "fastapi",
)
ERROR_STATUSES = frozenset({
    "model_error", "rag_error", "bank_error", "invest_error", "digital_error", "analytics_error",
})


def install_privacy_log_filter() -> None:
    """Подключает фильтр редактирования ПДн и секретов к логгерам и их обработчикам без дубликатов."""
    for logger_name in _RUNTIME_LOGGERS:
        logger = logging.getLogger(logger_name)
        if not any(isinstance(existing, PrivacyLogFilter) for existing in logger.filters):
            logger.addFilter(PrivacyLogFilter())
        for handler in logger.handlers:
            if not any(isinstance(existing, PrivacyLogFilter) for existing in handler.filters):
                handler.addFilter(PrivacyLogFilter())


def _validate_privacy_key_env() -> None:
    """Проверяет переменную ``AGENT_RUNTIME_PRIVACY_KEY_FILE``, если она задана в окружении."""
    if _PRIVACY_KEY_FILE_ENV not in os.environ:
        return
    raw_key_file = os.environ[_PRIVACY_KEY_FILE_ENV]
    if not isinstance(raw_key_file, str) or not raw_key_file.strip():
        raise PrivacyKeyError("Переменная AGENT_RUNTIME_PRIVACY_KEY_FILE не должна быть пустой.")
    key_path = Path(raw_key_file.strip())
    if key_path.is_symlink():
        raise PrivacyKeyError("Файл ключа ПДн не должен быть символической ссылкой.")
    if key_path.exists():
        PrivacyKeyring.load_existing_key(key_path)


def validate_configuration(*, require_model: bool = True) -> None:
    """Проверяет настройки адаптеров и открывает постоянные хранилища без сетевых запросов.

    При запуске без ключа отправителя допускает отсутствие настроек модели.
    Вызывает ValueError/PrivacyKeyError при неполной конфигурации и пробрасывает ошибки SQLite.
    """
    install_privacy_log_filter()
    if os.environ.get(_STATE_DB_ENV, "").strip() in ("", ":memory:"):
        raise ValueError("Для сервиса требуется файловая AGENT_RUNTIME_STATE_DB.")
    _validate_privacy_key_env()
    if require_model:
        VertexModelConfig.from_env()
    with ExitStack() as stores:
        _open_supervisor(stores, model=None, decision=False)


def execute(
    *,
    client_id: str | None,
    thread_id: str | None,
    message: str | None,
    approved: bool | None,
    operation_id: str | None,
    draft_hash: str | None,
) -> dict[str, Any]:
    """Выполняет сообщение или отдельное решение пользователя и возвращает ответ в формате CLI.

    Идентичность получает от вызывающей стороны, не подставляя клиента из окружения.
    Для решения требует постоянный журнал операций и не инициализирует модель.
    Вызывает ValueError при неверных реквизитах и PermissionError при несовпадении владельца.
    Закрывает все хранилища задания при успехе и ошибке.
    """
    install_privacy_log_filter()
    with ExitStack() as stores:
        if approved is None:
            if message is None or operation_id is not None or draft_hash is not None:
                raise ValueError("Новый запрос требует сообщения без реквизитов подтверждения.")
            model = VertexModel(VertexModelConfig.from_env())
            supervisor = _open_supervisor(stores, model=model, decision=False, client_id=client_id)
            result = supervisor.run(message, client_id=client_id, thread_id=thread_id)
        else:
            if message is not None or not isinstance(approved, bool):
                raise ValueError("Требуется явное согласие или отказ без текста сообщения.")
            if not thread_id:
                raise ValueError("Для --confirm и --reject необходимо указать --thread-id.")
            if not client_id:
                raise ValueError("Для --confirm и --reject необходимо указать --client-id или AGENT_RUNTIME_CLIENT_ID.")
            if operation_id is None and draft_hash is None:
                raise ValueError("Для --confirm и --reject необходимо указать --operation-id или --draft-hash.")
            if os.environ.get(_STATE_DB_ENV, "").strip() in ("", ":memory:"):
                raise ValueError("Для --confirm и --reject необходимо задать AGENT_RUNTIME_STATE_DB.")
            supervisor = _open_supervisor(stores, model=None, decision=True, client_id=client_id)
            result = supervisor.resume(
                thread_id=thread_id,
                client_id=client_id,
                approved=approved,
                operation_id=operation_id,
                draft_hash=draft_hash,
            )
        payload = asdict(result)
        for branch in ("invest", "digital", "analytics", "external"):
            if result.route != branch:
                payload.pop(f"{branch}_data")
        return payload


def _open_supervisor(
    stores: ExitStack,
    *,
    model: VertexModel | None,
    decision: bool,
    client_id: str | None = None,
) -> Supervisor:
    """Собирает единый слой инструментов, подграфы и Supervisor с закрытием ресурсов задания."""
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    privacy_engine = (
        PrivacyEngine.from_db_path(raw_path)
        if raw_path and raw_path != ":memory:"
        else PrivacyEngine.ephemeral()
    )
    stores.callback(privacy_engine.close)
    state_cipher = privacy_engine.state_cipher
    owner_client_id = resolve_owner_client_id(client_id)
    gateway = ExternalGateway.from_env()
    dynamic = None
    if gateway is not None:
        if not raw_path or raw_path == ":memory:":
            raise ValueError("Для внешних инструментов необходим постоянный журнал рантайма.")
        dynamic = DynamicRuntime(gateway, privacy_engine, raw_path)

    rag_search = None if decision else resolve_rag_search(HttpRagSearch.from_env)
    bank_service = HttpBankClient.from_env()
    invest_service = HttpInvestClient.from_env()
    digital_service = HttpDigitalClient.from_env()
    paper_enabled = resolve_invest_paper_enabled(has_invest_service=invest_service is not None)

    checkpointer, operation_store = _open_state_stores(stores, state_cipher=state_cipher)
    invest_store = (
        _open_invest_store(stores, state_cipher=state_cipher)
        if (invest_service is not None or paper_enabled)
        else None
    )
    trading = PaperTradingAdapter(invest_store) if (paper_enabled and invest_store is not None) else None
    digital_store = (
        _open_digital_store(stores, state_cipher=state_cipher) if digital_service is not None else None
    )
    analytics_store = None if decision else _open_analytics_store(stores, state_cipher=state_cipher)

    tool_ctx = build_runtime_tool_context(
        owner_client_id=owner_client_id,
        privacy_engine=privacy_engine,
        bank_service=bank_service,
        invest_service=invest_service,
        trading=trading,
        invest_store=invest_store,
        digital_service=digital_service,
        analytics_store=analytics_store,
    )
    return Supervisor(
        model,
        dynamic_runtime=dynamic,
        rag_search=rag_search,
        invest_runtime=_open_invest_runtime(
            invest_service,
            invest_store,
            model,
            trading=trading,
            privacy_engine=privacy_engine,
            tool_ctx=tool_ctx,
        ),
        digital_runtime=_open_digital_runtime(
            digital_service,
            model,
            digital_store=digital_store,
            privacy_engine=privacy_engine,
            tool_ctx=tool_ctx,
        ),
        analytics_runtime=(
            None
            if analytics_store is None
            else AnalyticsRuntime(
                analytics_store,
                model if isinstance(model, AnalyticsModel) else None,
                tool_executor=tool_ctx.tool_executor,
                privacy_engine=privacy_engine,
            )
        ),
        checkpointer=checkpointer,
        operation_store=operation_store,
        privacy_engine=privacy_engine,
        tool_registry=tool_ctx.tool_registry,
        connection_registry=tool_ctx.connection_registry,
        adapter_registry=tool_ctx.adapter_registry,
        tool_executor=tool_ctx.tool_executor,
        bank_connection_id=(
            tool_ctx.bank_adapter.connection_id if tool_ctx.bank_adapter is not None else None
        ),
        bank_provider_id=(
            tool_ctx.bank_adapter.provider_id if tool_ctx.bank_adapter is not None else None
        ),
    )


def _open_state_stores(
    stores: ExitStack,
    *,
    state_cipher: StateCipher | None = None,
) -> tuple[SqliteCheckpointSaver | None, SqliteBankOperationStore | None]:
    """Открывает постоянные SQLite-хранилища, если задана переменная ``AGENT_RUNTIME_STATE_DB``."""
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    if not raw_path:
        return None, None
    checkpointer = SqliteCheckpointSaver(raw_path, state_cipher=state_cipher)
    stores.callback(checkpointer.close)
    operation_store = SqliteBankOperationStore(raw_path, state_cipher=state_cipher)
    stores.callback(operation_store.close)
    return checkpointer, operation_store


def _open_invest_store(stores: ExitStack, *, state_cipher: StateCipher | None = None) -> InvestStore:
    """Открывает хранилище учебных инвестиционных заявок для обеих веток."""
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    store = InvestStore(raw_path or ":memory:", state_cipher=state_cipher)
    stores.callback(store.close)
    return store


def _open_digital_store(stores: ExitStack, *, state_cipher: StateCipher | None = None) -> DigitalStore:
    """Открывает хранилище черновиков и смарт-контрактов цифрового рубля."""
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    store = DigitalStore(raw_path or ":memory:", state_cipher=state_cipher)
    stores.callback(store.close)
    return store


def _open_analytics_store(stores: ExitStack, *, state_cipher: StateCipher | None = None) -> AnalyticsStore:
    """Открывает хранилище зашифрованных аналитических снимков и состояния уточнений."""
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    store = AnalyticsStore(raw_path or ":memory:", state_cipher=state_cipher)
    stores.callback(store.close)
    return store


def _open_invest_runtime(
    service: InvestService | None,
    store: InvestStore | None,
    model: VertexModel | None,
    *,
    trading: TradingAdapter | None,
    privacy_engine: PrivacyEngine,
    tool_ctx: RuntimeToolContext,
) -> InvestRuntime | None:
    """Подключает инвестиционную ветку и разрешает черновики при постоянном хранилище."""
    if (service is None and trading is None) or store is None:
        return None
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    invest_adapter = tool_ctx.invest_adapter or tool_ctx.paper_trading_adapter
    return InvestRuntime(
        service,
        store,
        model,
        allow_drafts=bool(raw_path and raw_path != ":memory:"),
        trading=trading,
        privacy_engine=privacy_engine,
        tool_executor=tool_ctx.tool_executor,
        connection_registry=tool_ctx.connection_registry,
        adapter_registry=tool_ctx.adapter_registry,
        capabilities=invest_adapter.capabilities if invest_adapter is not None else None,
        connection_id=invest_adapter.connection_id if invest_adapter is not None else None,
        provider_id=invest_adapter.provider_id if invest_adapter is not None else None,
    )


def _open_digital_runtime(
    service: DigitalService | None,
    model: VertexModel | None,
    *,
    digital_store: DigitalStore | None,
    privacy_engine: PrivacyEngine,
    tool_ctx: RuntimeToolContext,
) -> DigitalRuntime | None:
    """Открывает ветку цифрового рубля и разрешает черновики при постоянном хранилище."""
    if service is None or digital_store is None:
        return None
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    digital_adapter = tool_ctx.digital_adapter
    return DigitalRuntime(
        service,
        digital_store,
        model,
        allow_drafts=bool(raw_path and raw_path != ":memory:"),
        privacy_engine=privacy_engine,
        tool_executor=tool_ctx.tool_executor,
        connection_registry=tool_ctx.connection_registry,
        adapter_registry=tool_ctx.adapter_registry,
        capabilities=digital_adapter.capabilities if digital_adapter is not None else None,
        connection_id=digital_adapter.connection_id if digital_adapter is not None else None,
        provider_id=digital_adapter.provider_id if digital_adapter is not None else None,
    )
