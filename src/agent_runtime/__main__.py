"""Запускает Supervisor для одного UTF-8-сообщения, возобновления потока или чтения RAG."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import json
import os
import sys
from dataclasses import asdict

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
from .rag.graph import RagSearchError
from .rag.http import HttpRagSearch
from .shared.sqlite_checkpointer import SqliteCheckpointSaver
from .shared.vertex import VertexModel, VertexModelConfig
from .supervisor import MAX_MESSAGE_LENGTH, Supervisor

_MAX_INPUT_BYTES = MAX_MESSAGE_LENGTH * 4
_CLIENT_ID_ENV = "AGENT_RUNTIME_CLIENT_ID"
_STATE_DB_ENV = "AGENT_RUNTIME_STATE_DB"


def main() -> int:
    """Обрабатывает запрос Supervisor, подтверждение операции или чтение источника RAG.

    Возвращает:
        Код завершения процесса: ``0`` при успехе, ``1`` при ошибке модели или подграфа,
        ``2`` при неверных параметрах или нарушении прав, ``130`` при прерывании.

    Побочные эффекты:
        Читает переменные окружения, стандартный ввод (для нового запроса), файлы SQLite
        состояния и печатает JSON-результат в ``stdout`` или сообщение об ошибке в ``stderr``.
    """
    parser = argparse.ArgumentParser(description="Обрабатывает одну UTF-8-строку из стандартного ввода.")
    parser.add_argument("--rag-source", nargs=2, metavar=("DOCUMENT_ID", "VERSION"), help="Печатает источник RAG.")
    parser.add_argument("--client-id", help="Идентификатор клиента из доверенного окружения запуска.")
    parser.add_argument("--thread-id", help="Идентификатор потока диалога или операции.")
    decision_group = parser.add_mutually_exclusive_group()
    decision_group.add_argument(
        "--confirm", action="store_true", help="Подтверждает операцию по --operation-id или --draft-hash."
    )
    decision_group.add_argument(
        "--reject", action="store_true", help="Отклоняет операцию по --operation-id или --draft-hash."
    )
    parser.add_argument("--operation-id", help="Идентификатор подтверждаемой или отклоняемой операции.")
    parser.add_argument("--draft-hash", help="Контрольный SHA-256 хэш проекта операции.")
    arguments = parser.parse_args()

    stores = ExitStack()
    try:
        if arguments.rag_source is not None:
            if arguments.confirm or arguments.reject:
                raise ValueError("Флаг --rag-source нельзя совмещать с --confirm или --reject.")
            rag_search = HttpRagSearch.from_env()
            if rag_search is None:
                raise ValueError("Доступ к источникам базы знаний не настроен.")
            text = rag_search.read_source(*arguments.rag_source)
            print(json.dumps({"text": text}, ensure_ascii=True))
            return 0

        client_id = _resolve_client_id(arguments.client_id)

        is_decision = arguments.confirm or arguments.reject
        if is_decision:
            if not arguments.thread_id:
                raise ValueError("Для --confirm и --reject необходимо указать --thread-id.")
            if not client_id:
                raise ValueError("Для --confirm и --reject необходимо указать --client-id или AGENT_RUNTIME_CLIENT_ID.")
            if arguments.operation_id is None and arguments.draft_hash is None:
                raise ValueError("Для --confirm и --reject необходимо указать --operation-id или --draft-hash.")
            rag_search = None
            model = None
            message = None
        else:
            if arguments.operation_id is not None or arguments.draft_hash is not None:
                raise ValueError(
                    "Параметры --operation-id и --draft-hash используются только с --confirm или --reject."
                )
            message = _read_message()
            rag_search = HttpRagSearch.from_env()
            bank_service = HttpBankClient.from_env()
            model = VertexModel(VertexModelConfig.from_env())

        checkpointer, operation_store = _open_state_stores(stores)
        if is_decision:
            if checkpointer is None:
                raise ValueError("Для --confirm и --reject необходимо задать AGENT_RUNTIME_STATE_DB.")
            bank_service = HttpBankClient.from_env()
        invest_service = HttpInvestClient.from_env()
        digital_service = HttpDigitalClient.from_env()
        invest_store = _open_invest_store(stores) if invest_service is not None else None
        supervisor = Supervisor(
            model,
            rag_search=rag_search,
            bank_service=bank_service,
            invest_runtime=_open_invest_runtime(invest_service, invest_store, model),
            digital_runtime=_open_digital_runtime(stores, digital_service, model),
            analytics_runtime=(
                _open_analytics_runtime(stores, model, bank_service, invest_service, digital_service, invest_store)
                if not is_decision else None
            ),
            checkpointer=checkpointer,
            operation_store=operation_store,
        )
        if message is None:
            result = supervisor.resume(
                thread_id=arguments.thread_id,
                client_id=client_id,
                approved=bool(arguments.confirm),
                operation_id=arguments.operation_id,
                draft_hash=arguments.draft_hash,
            )
        else:
            result = supervisor.run(message, client_id=client_id, thread_id=arguments.thread_id)
        payload = asdict(result)
        if result.route != "invest":
            payload.pop("invest_data")
        if result.route != "digital":
            payload.pop("digital_data")
        if result.route != "analytics":
            payload.pop("analytics_data")
        print(json.dumps(payload))
    except (ValueError, PermissionError) as error:
        print(str(error), file=sys.stderr)
        return 2
    except RagSearchError:
        print("Не удалось прочитать источник базы знаний.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    finally:
        stores.close()
    return 1 if result.status in (
        "model_error", "rag_error", "bank_error", "invest_error", "digital_error", "analytics_error"
    ) else 0


def _resolve_client_id(explicit: str | None) -> str | None:
    """Возвращает идентификатор клиента из аргумента CLI или переменной окружения."""
    if explicit is not None:
        cleaned = explicit.strip()
        if not cleaned:
            raise ValueError("Параметр --client-id не может быть пустым.")
        return cleaned
    env_value = os.environ.get(_CLIENT_ID_ENV, "").strip()
    return env_value or None


def _open_state_stores(stores: ExitStack) -> tuple[SqliteCheckpointSaver | None, SqliteBankOperationStore | None]:
    """Открывает постоянные SQLite-хранилища, если задана переменная ``AGENT_RUNTIME_STATE_DB``."""
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    if not raw_path:
        return None, None
    checkpointer = SqliteCheckpointSaver(raw_path)
    stores.callback(checkpointer.close)
    operation_store = SqliteBankOperationStore(raw_path)
    stores.callback(operation_store.close)
    return checkpointer, operation_store


def _open_invest_store(stores: ExitStack) -> InvestStore:
    """Открывает хранилище учебных инвестиционных заявок для обеих веток."""
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    store = InvestStore(raw_path or ":memory:")
    stores.callback(store.close)
    return store


def _open_invest_runtime(
    service: HttpInvestClient | None, store: InvestStore | None, model: VertexModel | None
) -> InvestRuntime | None:
    """Подключает инвестиционную ветку и разрешает черновики при постоянном хранилище."""
    if service is None or store is None:
        return None
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    return InvestRuntime(service, store, model, allow_drafts=bool(raw_path and raw_path != ":memory:"))


def _open_digital_runtime(
    stores: ExitStack, service: HttpDigitalClient | None, model: VertexModel | None
) -> DigitalRuntime | None:
    """Открывает ветку цифрового рубля и разрешает черновики при постоянном хранилище."""
    if service is None:
        return None
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    store = DigitalStore(raw_path or ":memory:")
    stores.callback(store.close)
    return DigitalRuntime(service, store, model, allow_drafts=bool(raw_path and raw_path != ":memory:"))


def _open_analytics_runtime(
    stores: ExitStack,
    model: VertexModel | None,
    bank_service: HttpBankClient | None,
    invest_service: HttpInvestClient | None,
    digital_service: HttpDigitalClient | None,
    invest_store: InvestStore | None,
) -> AnalyticsRuntime | None:
    """Открывает аналитическое чтение для настроенных подключений и общий файл снимков."""
    if bank_service is None and invest_service is None and digital_service is None:
        return None
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    store = AnalyticsStore(raw_path or ":memory:")
    stores.callback(store.close)
    return AnalyticsRuntime(
        store,
        model if isinstance(model, AnalyticsModel) else None,
        bank_reader=wrap_bank_reader(bank_service),
        invest_reader=wrap_invest_reader(invest_service, invest_store=invest_store),
        digital_reader=wrap_digital_reader(digital_service),
    )


def _read_message() -> str:
    """Ограничивает чтение одной строки числом байтов и символов UTF-8."""
    line = sys.stdin.buffer.readline(_MAX_INPUT_BYTES + 2).removesuffix(b"\n").removesuffix(b"\r")
    if len(line) > _MAX_INPUT_BYTES:
        raise ValueError(f"Введи сообщение длиной до {MAX_MESSAGE_LENGTH} символов.")
    try:
        message = line.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Стандартный ввод должен содержать корректный текст UTF-8.") from None
    if len(message) > MAX_MESSAGE_LENGTH or not message.strip():
        raise ValueError(f"Введи непустое сообщение длиной до {MAX_MESSAGE_LENGTH} символов.")
    return message


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
