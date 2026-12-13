"""Выполняет один вызов Supervisor в отдельном процессе с предельным временем жизни."""

from collections.abc import Callable
import json
import multiprocessing
from multiprocessing.connection import Connection
import os
from threading import Event, Thread
import time
from typing import Any

from .execution import ERROR_STATUSES, install_privacy_log_filter
from .privacy import (
    PrivacyAuthSecretInputError,
    PrivacyBindingError,
    PrivacyEgressViolationError,
    PrivacyKeyError,
    PrivacyStorageError,
)

Execute = Callable[..., dict[str, Any]]
Outcome = tuple[str, str | None, bytes | None]
_MAX_RESULT = 2**20


def _watch_parent() -> None:
    """Завершает осиротевший процесс при аварии сервиса."""
    parent = multiprocessing.parent_process()
    if parent is not None:
        parent.join()
        os._exit(1)


def _invoke(send: Connection, execute: Execute, params: dict[str, Any]) -> None:
    """Передаёт родителю JSON или фиксированный код ошибки без текста исключения."""
    install_privacy_log_filter()
    Thread(target=_watch_parent, daemon=True).start()
    with send:
        if not multiprocessing.parent_process().is_alive():
            return
        try:
            result = execute(**params)
            if not isinstance(result.get("status"), str):
                raise RuntimeError("Ожидается статус Supervisor.")
            raw = json.dumps(result, allow_nan=False, ensure_ascii=False).encode()
            send.send_bytes(raw if len(raw) <= _MAX_RESULT else b"result_too_large")
        except PermissionError:
            send.send_bytes(b"access_denied")
        except (ValueError, PrivacyAuthSecretInputError, PrivacyBindingError, PrivacyEgressViolationError):
            send.send_bytes(b"invalid_request")
        except (PrivacyKeyError, PrivacyStorageError):
            send.send_bytes(b"reconciliation_required")
        except Exception:
            # Неизвестное исключение может возникнуть уже после отправки поручения.
            send.send_bytes(b"reconciliation_required")


def run(execute: Execute, params: dict[str, Any], timeout: float, stop: Event) -> Outcome:
    """Ограничивает время вызова в секундах, включая загрузку Python и зависимостей.

    Аргументы:
        execute: Импортируемая функция исполнения.
        params: Проверенные параметры запроса, передаются по каналу, не через командную строку.
        timeout: Максимальная длительность одного вызова в секундах.
        stop: Сигнал остановки всей очереди.

    Возвращает:
        Статус задачи, безопасный код ошибки и сериализованный результат при наличии.
        Прерывание процесса не доказывает отмену операции у поставщика.
    """
    ctx = multiprocessing.get_context("spawn")
    receive, send = ctx.Pipe(duplex=False)
    child = ctx.Process(target=_invoke, args=(send, execute, params), daemon=True)
    deadline = time.monotonic() + timeout
    uncertain: Outcome = ("interrupted", "reconciliation_required", None)
    with receive, send:
        try:
            if stop.is_set():
                return uncertain
            child.start()
            send.close()
            while not stop.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return "interrupted", "execution_timeout", None
                if not receive.poll(min(0.1, remaining)):
                    continue
                raw = receive.recv_bytes(_MAX_RESULT)
                if raw in (b"access_denied", b"invalid_request"):
                    return "failed", raw.decode(), None
                if raw == b"result_too_large":
                    return "interrupted", "result_too_large", None
                if raw == b"reconciliation_required":
                    return uncertain
                status = json.loads(raw)["status"]
                if status in ERROR_STATUSES:
                    return "failed", status, raw
                return "succeeded", None, raw
            return uncertain
        except EOFError:
            # Канал уже закрыт. Даём дочернему процессу дописать диагностику ошибки запуска.
            child.join(timeout=0.5)
            return uncertain
        except (OSError, ValueError):
            return uncertain
        finally:
            if child.pid is not None:
                if child.is_alive():
                    child.kill()
                child.join()
            child.close()
