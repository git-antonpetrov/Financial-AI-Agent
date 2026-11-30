"""Запускает Supervisor для одного UTF-8-сообщения, возобновления потока или чтения RAG."""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict

from .bank_http import HttpBankClient
from .bank_store import SqliteBankOperationStore, SqliteCheckpointSaver
from .rag import RagSearchError
from .rag_http import HttpRagSearch
from .supervisor import MAX_MESSAGE_LENGTH, Supervisor
from .vertex import VertexModel, VertexModelConfig

_MAX_INPUT_BYTES = MAX_MESSAGE_LENGTH * 4
_CLIENT_ID_ENV = "AGENT_RUNTIME_CLIENT_ID"
_STATE_DB_ENV = "AGENT_RUNTIME_STATE_DB"


def main() -> int:
    """Обрабатывает запрос Supervisor, подтверждение операции или чтение источника RAG.

    Возвращает:
        Код завершения процесса: ``0`` при успехе, ``1`` при ошибке модели/RAG/банка,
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

    checkpointer: SqliteCheckpointSaver | None = None
    operation_store: SqliteBankOperationStore | None = None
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

        if arguments.confirm or arguments.reject:
            if not arguments.thread_id:
                raise ValueError("Для --confirm и --reject необходимо указать --thread-id.")
            if not client_id:
                raise ValueError("Для --confirm и --reject необходимо указать --client-id или AGENT_RUNTIME_CLIENT_ID.")
            if arguments.operation_id is None and arguments.draft_hash is None:
                raise ValueError("Для --confirm и --reject необходимо указать --operation-id или --draft-hash.")
            checkpointer, operation_store = _open_state_stores()
            if checkpointer is None or operation_store is None:
                raise ValueError("Для --confirm и --reject необходимо задать AGENT_RUNTIME_STATE_DB.")
            bank_service = HttpBankClient.from_env()
            supervisor = Supervisor(
                None,
                bank_service=bank_service,
                checkpointer=checkpointer,
                operation_store=operation_store,
            )
            result = supervisor.resume(
                thread_id=arguments.thread_id,
                client_id=client_id,
                approved=bool(arguments.confirm),
                operation_id=arguments.operation_id,
                draft_hash=arguments.draft_hash,
            )
            print(json.dumps(asdict(result)))
        else:
            if arguments.operation_id is not None or arguments.draft_hash is not None:
                raise ValueError(
                    "Параметры --operation-id и --draft-hash используются только с --confirm или --reject."
                )
            message = _read_message()
            rag_search = HttpRagSearch.from_env()
            bank_service = HttpBankClient.from_env()
            model = VertexModel(VertexModelConfig.from_env())
            checkpointer, operation_store = _open_state_stores()
            supervisor = Supervisor(
                model,
                rag_search=rag_search,
                bank_service=bank_service,
                checkpointer=checkpointer,
                operation_store=operation_store,
            )
            result = supervisor.run(message, client_id=client_id, thread_id=arguments.thread_id)
            print(json.dumps(asdict(result)))
    except (ValueError, PermissionError) as error:
        print(str(error), file=sys.stderr)
        return 2
    except RagSearchError:
        print("Не удалось прочитать источник базы знаний.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    finally:
        try:
            if operation_store is not None:
                operation_store.close()
        finally:
            if checkpointer is not None:
                checkpointer.close()
    return 1 if result.status in ("model_error", "rag_error", "bank_error") else 0


def _resolve_client_id(explicit: str | None) -> str | None:
    """Возвращает идентификатор клиента из аргумента CLI или переменной окружения."""
    if explicit is not None:
        cleaned = explicit.strip()
        if not cleaned:
            raise ValueError("Параметр --client-id не может быть пустым.")
        return cleaned
    env_value = os.environ.get(_CLIENT_ID_ENV, "").strip()
    return env_value or None


def _open_state_stores() -> tuple[SqliteCheckpointSaver | None, SqliteBankOperationStore | None]:
    """Открывает постоянные SQLite-хранилища, если задана переменная ``AGENT_RUNTIME_STATE_DB``."""
    raw_path = os.environ.get(_STATE_DB_ENV, "").strip()
    if not raw_path:
        return None, None
    checkpointer = SqliteCheckpointSaver(raw_path)
    try:
        operation_store = SqliteBankOperationStore(raw_path)
    except Exception:
        checkpointer.close()
        raise
    return checkpointer, operation_store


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
