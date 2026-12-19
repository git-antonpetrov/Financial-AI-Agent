"""Запускает Supervisor для одного UTF-8-сообщения, возобновления потока или чтения RAG."""

from __future__ import annotations

import argparse
import json
import os
import sys

from .shared.models import MAX_MESSAGE_LENGTH

_MAX_INPUT_BYTES = MAX_MESSAGE_LENGTH * 4
_CLIENT_ID_ENV = "AGENT_RUNTIME_CLIENT_ID"


def main() -> int:
    """Обрабатывает запрос Supervisor, подтверждение операции или чтение источника RAG.

    Возвращает:
        Код завершения процесса: ``0`` при успехе, ``1`` при ошибке модели или подграфа,
        ``2`` при неверных параметрах или нарушении прав, ``130`` при прерывании.

    Побочные эффекты:
        Читает переменные окружения, стандартный ввод (для нового запроса), состояние
        PostgreSQL и печатает JSON-результат в ``stdout`` или сообщение об ошибке в ``stderr``.
    """
    parser = argparse.ArgumentParser(description="Обрабатывает одну UTF-8-строку из стандартного ввода.")
    parser.add_argument("--rag-source", nargs=2, metavar=("DOCUMENT_ID", "VERSION"), help="Печатает источник RAG.")
    parser.add_argument("--offset", type=int, default=0, help="Смещение чтения источника.")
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
    # Справка работает без загрузки LangGraph, моделей и подключений к хранилищам.
    from .agents.knowledge.graph import KnowledgeAgent
    from .agents.knowledge.rag import RagSearchError
    from .agents.supervisor.execution import ERROR_STATUSES, execute, install_privacy_log_filter
    from .privacy import PrivacyError, PrivacyStorageError, sanitize_exception_message
    from .storage.postgres import PostgresError
    from .tools.connectors.gateway import ExternalGateway

    install_privacy_log_filter()

    try:
        if arguments.rag_source is not None:
            if arguments.confirm or arguments.reject:
                raise ValueError("Флаг --rag-source нельзя совмещать с --confirm или --reject.")
            owner = _resolve_client_id(arguments.client_id)
            gateway = ExternalGateway.from_env()
            if not owner or not gateway:
                raise ValueError("Доступ к источникам базы знаний не настроен.")
            text = KnowledgeAgent(gateway, owner).read(*arguments.rag_source, offset=arguments.offset)
            print(json.dumps({"text": text}, ensure_ascii=True))
            return 0

        client_id = _resolve_client_id(arguments.client_id)

        approved = arguments.confirm if arguments.confirm or arguments.reject else None
        if approved is None and (arguments.operation_id is not None or arguments.draft_hash is not None):
            raise ValueError("Параметры --operation-id и --draft-hash используются только с --confirm или --reject.")
        payload = execute(
            client_id=client_id,
            thread_id=arguments.thread_id,
            message=_read_message() if approved is None else None,
            approved=approved,
            operation_id=arguments.operation_id,
            draft_hash=arguments.draft_hash,
        )
        print(json.dumps(payload))
    except (ValueError, PermissionError) as error:
        print(sanitize_exception_message(error), file=sys.stderr)
        return 2
    except PostgresError:
        print("Ошибка хранилища рантайма.", file=sys.stderr)
        return 1
    except PrivacyStorageError as error:
        print(sanitize_exception_message(error), file=sys.stderr)
        return 1
    except PrivacyError as error:
        print(sanitize_exception_message(error), file=sys.stderr)
        return 2
    except RagSearchError:
        print("Не удалось прочитать источник базы знаний.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 1 if payload["status"] in ERROR_STATUSES else 0


def _resolve_client_id(explicit: str | None) -> str | None:
    """Возвращает идентификатор клиента из аргумента CLI или переменной окружения."""
    if explicit is not None:
        cleaned = explicit.strip()
        if not cleaned:
            raise ValueError("Параметр --client-id не может быть пустым.")
        return cleaned
    env_value = os.environ.get(_CLIENT_ID_ENV, "").strip()
    return env_value or None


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
