"""Запускает Supervisor для одного UTF-8-сообщения из стандартного ввода."""

import argparse
import json
import sys
from dataclasses import asdict

from .rag import RagSearchError
from .rag_http import HttpRagSearch
from .supervisor import MAX_MESSAGE_LENGTH, Supervisor
from .vertex import VertexModel, VertexModelConfig

_MAX_INPUT_BYTES = MAX_MESSAGE_LENGTH * 4


def main() -> int:
    """Обрабатывает запрос Supervisor или читает подписанный источник."""
    parser = argparse.ArgumentParser(description="Обрабатывает одну UTF-8-строку из стандартного ввода.")
    parser.add_argument("--rag-source", nargs=2, metavar=("DOCUMENT_ID", "VERSION"), help="Печатает источник RAG.")
    arguments = parser.parse_args()
    try:
        if arguments.rag_source is not None:
            rag_search = HttpRagSearch.from_env()
            if rag_search is None:
                raise ValueError("Доступ к источникам базы знаний не настроен.")
            text = rag_search.read_source(*arguments.rag_source)
            print(json.dumps({"text": text}, ensure_ascii=True))
            return 0
        message = _read_message()
        rag_search = HttpRagSearch.from_env()
        model = VertexModel(VertexModelConfig.from_env())
        result = Supervisor(model, rag_search=rag_search).run(message)
        print(json.dumps(asdict(result)))
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    except RagSearchError:
        print("Не удалось прочитать источник базы знаний.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 1 if result.status in ("model_error", "rag_error") else 0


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
