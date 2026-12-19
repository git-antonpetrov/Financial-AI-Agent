"""Изолирует выполнение Supervisor в дочернем процессе с ограниченным временем задания."""

from collections.abc import Callable
from contextvars import Context
import json
import multiprocessing
from multiprocessing.connection import Connection
import os
from threading import Event, Thread
import time
from typing import Any

from ..agents.supervisor.execution import ERROR_STATUSES, install_privacy_log_filter
from ..privacy import (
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


def _execute(execute: Execute, params: dict[str, Any]) -> bytes:
    """Формирует JSON либо фиксированный код отказа без текста исключения."""
    try:
        result = execute(**params)
        if not isinstance(result.get("status"), str):
            raise RuntimeError("Ожидается статус Supervisor.")
        raw = json.dumps(result, allow_nan=False, ensure_ascii=False).encode()
        return raw if len(raw) <= _MAX_RESULT else b"result_too_large"
    except PermissionError:
        return b"access_denied"
    except (ValueError, PrivacyAuthSecretInputError, PrivacyBindingError, PrivacyEgressViolationError):
        return b"invalid_request"
    except (PrivacyKeyError, PrivacyStorageError):
        return b"reconciliation_required"
    except Exception:
        # Неизвестное исключение может возникнуть уже после отправки поручения.
        return b"reconciliation_required"


def _outcome(raw: bytes) -> Outcome:
    """Переводит ответ процесса в статус задания без повторного вызова инструмента."""
    if raw in (b"access_denied", b"invalid_request"):
        return "failed", raw.decode(), None
    if raw in (b"result_too_large", b"reconciliation_required"):
        return "interrupted", raw.decode(), None
    status = json.loads(raw)["status"]
    return ("failed", status, raw) if status in ERROR_STATUSES else ("succeeded", None, raw)


def _invoke(send: Connection, execute: Execute, params: dict[str, Any]) -> None:
    """Обслуживает одно задание в отдельном процессе обычного Python."""
    install_privacy_log_filter()
    Thread(target=_watch_parent, daemon=True).start()
    with send:
        if multiprocessing.parent_process().is_alive():
            send.send_bytes(_execute(execute, params))


def _serve(pipe: Connection, execute: Execute) -> None:
    """Принимает только JSON по приватному каналу и очищает контекст между диалогами."""
    install_privacy_log_filter()
    Thread(target=_watch_parent, daemon=True).start()
    with pipe:
        pipe.send_bytes(b"ready")
        while request := pipe.recv_bytes(_MAX_RESULT):
            if not multiprocessing.parent_process().is_alive():
                return
            pipe.send_bytes(Context().run(_execute, execute, json.loads(request)))
            del request


class GramineWorker:
    """Запускает один PAL до открытия сокетов и потоков API и не пересоздаёт его после сбоя."""

    def __init__(self, execute: Execute) -> None:
        context = multiprocessing.get_context("spawn")
        self._broken = False
        self._pipe, child_pipe = context.Pipe()
        self._child = context.Process(target=_serve, args=(child_pipe, execute), daemon=True)
        try:
            with child_pipe:
                self._child.start()
            if not self._pipe.poll(60) or self._pipe.recv_bytes(5) != b"ready":
                raise RuntimeError("Обработчик Gramine не готов.")
        except BaseException:
            self.close()
            raise

    def alive(self) -> bool:
        """Обнаруживает выход обработчика до захвата очередного задания."""
        return not self._broken and not self._pipe.closed and self._child.is_alive()

    def run(self, params: dict[str, Any], timeout: float, stop: Event) -> Outcome:
        """Останавливает обработчик при таймауте, нарушении канала или закрытии очереди."""
        deadline = time.monotonic() + timeout
        finished = Event()
        response: list[bytes] = []

        def exchange() -> None:
            """Ограничивает ожидание даже при частичной передаче кадра через Pipe."""
            try:
                self._pipe.send_bytes(json.dumps(params, ensure_ascii=False, allow_nan=False).encode())
                response.append(self._pipe.recv_bytes(_MAX_RESULT))
            except (EOFError, OSError, ValueError):
                pass
            finally:
                finished.set()

        if not stop.is_set():
            Thread(target=exchange, daemon=True).start()
            while not stop.is_set() and time.monotonic() < deadline:
                if finished.wait(min(0.1, max(0.0, deadline - time.monotonic()))):
                    if response:
                        return _outcome(response[0])
                    break
        self._broken = True
        if self._child.is_alive():
            self._child.kill()
        self._child.join(timeout=2)
        error = "execution_timeout" if time.monotonic() >= deadline else "reconciliation_required"
        return "interrupted", error, None

    def close(self) -> None:
        """Завершает ожидающий процесс и закрывает дескрипторы после остановки очереди."""
        if self._pipe.closed:
            return
        if self.alive():
            try:
                self._pipe.send_bytes(b"")
            except OSError:
                pass
            self._child.join(timeout=2)
        if self._child.is_alive():
            self._child.kill()
            self._child.join(timeout=2)
        self._pipe.close()
        self._child.close()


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
                return _outcome(receive.recv_bytes(_MAX_RESULT))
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
