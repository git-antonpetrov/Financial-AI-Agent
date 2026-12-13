"""Собирает изолированный Supervisor для одного задания внутреннего сервиса или CLI."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import asdict
import logging
import os
from pathlib import Path
from typing import Any

from .analytics.graph import AnalyticsRuntime
from .analytics.models import AnalyticsModel, wrap_bank_reader, wrap_digital_reader, wrap_invest_reader
from .analytics.store import AnalyticsStore
from .bank.http import HttpBankClient
from .bank.store import SqliteBankOperationStore
from .digital.graph import DigitalRuntime
from .digital.http import HttpDigitalClient
from .digital.store import DigitalStore
from .invest.graph import InvestRuntime
from .invest.http import HttpInvestClient
from .invest.store import InvestStore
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
            supervisor = _open_supervisor(stores, model=model, decision=False)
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
            supervisor = _open_supervisor(stores, model=None, decision=True)
            result = supervisor.resume(
                thread_id=thread_id,
                client_id=client_id,
                approved=approved,
                operation_id=operation_id,
                draft_hash=draft_hash,
            )
        payload = asdict(result)
        for branch in ("invest", "digital", "analytics"):
            if result.route != branch:
                payload.pop(f"{branch}_data")
        return payload


def _open_supervisor(stores: ExitStack, *, model: VertexModel | None, decision: bool) -> Supervisor:
    """Собирает граф с общим движком защиты ПДн и регистрирует закрытие ресурсов задания."""
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    privacy_engine = (
        PrivacyEngine.from_db_path(raw_path)
        if raw_path and raw_path != ":memory:"
        else PrivacyEngine.ephemeral()
    )
    stores.callback(privacy_engine.close)
    state_cipher = privacy_engine.state_cipher

    rag_search = None if decision else HttpRagSearch.from_env()
    bank_service = HttpBankClient.from_env()
    invest_service = HttpInvestClient.from_env()
    digital_service = HttpDigitalClient.from_env()
    checkpointer, operation_store = _open_state_stores(stores, state_cipher=state_cipher)
    invest_store = _open_invest_store(stores, state_cipher=state_cipher) if invest_service is not None else None
    return Supervisor(
        model,
        rag_search=rag_search,
        bank_service=bank_service,
        invest_runtime=_open_invest_runtime(
            invest_service, invest_store, model, privacy_engine=privacy_engine
        ),
        digital_runtime=_open_digital_runtime(
            stores, digital_service, model, privacy_engine=privacy_engine
        ),
        analytics_runtime=(
            None
            if decision
            else _open_analytics_runtime(
                stores,
                model,
                bank_service,
                invest_service,
                digital_service,
                invest_store,
                privacy_engine=privacy_engine,
            )
        ),
        checkpointer=checkpointer,
        operation_store=operation_store,
        privacy_engine=privacy_engine,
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


def _open_invest_runtime(
    service: HttpInvestClient | None,
    store: InvestStore | None,
    model: VertexModel | None,
    *,
    privacy_engine: PrivacyEngine | None = None,
) -> InvestRuntime | None:
    """Подключает инвестиционную ветку и разрешает черновики при постоянном хранилище."""
    if service is None or store is None:
        return None
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    return InvestRuntime(
        service,
        store,
        model,
        allow_drafts=bool(raw_path and raw_path != ":memory:"),
        privacy_engine=privacy_engine,
    )


def _open_digital_runtime(
    stores: ExitStack,
    service: HttpDigitalClient | None,
    model: VertexModel | None,
    *,
    privacy_engine: PrivacyEngine | None = None,
) -> DigitalRuntime | None:
    """Открывает ветку цифрового рубля и разрешает черновики при постоянном хранилище."""
    if service is None:
        return None
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    state_cipher = privacy_engine.state_cipher if privacy_engine is not None else None
    store = DigitalStore(raw_path or ":memory:", state_cipher=state_cipher)
    stores.callback(store.close)
    return DigitalRuntime(
        service,
        store,
        model,
        allow_drafts=bool(raw_path and raw_path != ":memory:"),
        privacy_engine=privacy_engine,
    )


def _open_analytics_runtime(
    stores: ExitStack,
    model: VertexModel | None,
    bank_service: HttpBankClient | None,
    invest_service: HttpInvestClient | None,
    digital_service: HttpDigitalClient | None,
    invest_store: InvestStore | None,
    *,
    privacy_engine: PrivacyEngine | None = None,
) -> AnalyticsRuntime | None:
    """Открывает аналитическое чтение для настроенных подключений и общий файл снимков."""
    if bank_service is None and invest_service is None and digital_service is None:
        return None
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    state_cipher = privacy_engine.state_cipher if privacy_engine is not None else None
    store = AnalyticsStore(raw_path or ":memory:", state_cipher=state_cipher)
    stores.callback(store.close)
    return AnalyticsRuntime(
        store,
        model if isinstance(model, AnalyticsModel) else None,
        bank_reader=wrap_bank_reader(bank_service),
        invest_reader=wrap_invest_reader(invest_service, invest_store=invest_store),
        digital_reader=wrap_digital_reader(digital_service),
        privacy_engine=privacy_engine,
    )
