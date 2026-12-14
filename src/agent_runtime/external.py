"""Разрешает инструменты по подписанным снимкам и вызывает коннекторы по фиксированным Unix-сокетам."""

from __future__ import annotations

import base64
from contextlib import closing
import hashlib
import logging
import os
from pathlib import Path
import sqlite3
import stat
import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import httpx

from src.common.connector_wire import (
    KINDS,
    MAX_WIRE_BYTES,
    ExternalTool,
    VerifiedCatalog,
    WireRequest,
    WireResult,
    canonical_json,
    decode_json,
    validate_payload,
    verify_catalog,
    verify_request,
)

from .shared.sqlite_utils import _open_sqlite

_LOG = logging.getLogger("agent_runtime.external")


class ExternalDenied(ValueError):
    """Отклоняет запрос, который гарантированно ещё не был отправлен."""


class ExternalUncertain(RuntimeError):
    """Требует сверки при возможной отправке команды, включая конкурентный повтор."""


def _snapshot_tools(snapshot: VerifiedCatalog, owner: str, writes: bool) -> list[ExternalTool]:
    """Предоставляет только подписанные права владельца с учётом локального запрета записи."""
    return [
        ExternalTool(**tool.model_dump(), kind=snapshot.catalog.kind, digest=snapshot.digest)
        for tool in snapshot.catalog.tools
        if tool.enabled and owner in tool.owners and (tool.effect == "read" or writes)
    ]


class ExternalGateway:
    """Изолирует обращения к локальным коннекторам от интерфейса модели и адресов из каталога."""

    def __init__(self, *, key: str, directory: Path, state: str, writes: bool = False) -> None:
        """Проверяет доверенный ключ и создаёт в текущем хранилище защиту версий и отправок."""
        Ed25519PublicKey.from_public_bytes(base64.b64decode(key, validate=True))
        if not directory.is_absolute() or not state or state == ":memory:":
            raise ValueError("Для подключения нужны абсолютный путь UDS и постоянное состояние.")
        self._key = key
        self._directory = directory
        self._writes = writes
        self._state = state
        with closing(_open_sqlite(state)) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS connector_versions ("
                "kind TEXT PRIMARY KEY, revision INTEGER NOT NULL, digest TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS connector_sends ("
                "operation_id TEXT PRIMARY KEY, binding TEXT NOT NULL, cancelled INTEGER NOT NULL DEFAULT 0)"
            )

    @classmethod
    def from_env(cls) -> ExternalGateway | None:
        """Включает внешний каталог только по наличию отдельного открытого ключа."""
        key = os.getenv("AGENT_RUNTIME_CONNECTOR_KEY", "").strip()
        if not key:
            return None
        issuer = os.getenv("AGENT_RUNTIME_ISSUER_KEY", "").strip()
        if issuer and base64.b64decode(issuer, validate=True) == base64.b64decode(key, validate=True):
            raise ValueError("Для каталога и запросов API необходимы разные ключи.")
        flag = os.getenv("AGENT_RUNTIME_CONNECTOR_WRITES", "false").strip().lower()
        if flag not in ("true", "false"):
            raise ValueError("AGENT_RUNTIME_CONNECTOR_WRITES принимает true или false.")
        return cls(
            key=key,
            directory=Path(os.getenv("AGENT_RUNTIME_CONNECTOR_DIR", "/app/connectors")),
            state=os.getenv("AGENT_RUNTIME_STATE_DB", "").strip(),
            writes=flag == "true",
        )

    def _exchange(self, kind: str, method: str, body: bytes | None = None) -> bytes:
        """Ограничивает размер, маршрут и время ответа, исключает редиректы и внешние прокси."""
        if kind not in KINDS or method not in ("list_tools", "execute", "get_status", "cancel"):
            raise ValueError("Неизвестный маршрут.")
        socket = self._directory / kind / "connector.sock"
        info = socket.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
            raise ValueError("Небезопасные разрешения сокета коннектора.")
        transport = httpx.HTTPTransport(uds=str(socket), retries=0, trust_env=False)
        timeout = 3.0 if body is None else 15.0
        deadline = time.monotonic() + timeout
        headers = {"Content-Type": "application/json", "Accept-Encoding": "identity"}
        with httpx.Client(transport=transport, trust_env=False, timeout=httpx.Timeout(timeout, connect=0.5)) as client:
            with client.stream(
                "GET" if body is None else "POST", f"http://connector/v1/{method}", headers=headers, content=body
            ) as response:
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise ValueError("Коннектор не подтвердил запрос.")
                payload = bytearray()
                for chunk in response.iter_raw():
                    if time.monotonic() >= deadline or len(payload) + len(chunk) > MAX_WIRE_BYTES:
                        raise ValueError("Ответ коннектора превышает лимиты.")
                    payload.extend(chunk)
                return bytes(payload)

    def _load(self, kind: str) -> VerifiedCatalog:
        """Атомарно запрещает откат и подмену принятой ревизии, в том числе после перезапуска."""
        snapshot = verify_catalog(self._exchange(kind, "list_tools"), kind, self._key)
        revision = snapshot.catalog.revision
        with closing(_open_sqlite(self._state)) as db:
            db.execute("PRAGMA synchronous=FULL")
            accepted = db.execute(
                "INSERT INTO connector_versions(kind,revision,digest) VALUES(?,?,?) "
                "ON CONFLICT(kind) DO UPDATE SET revision=excluded.revision,digest=excluded.digest "
                "WHERE excluded.revision>revision OR (excluded.revision=revision AND excluded.digest=digest)",
                (kind, revision, snapshot.digest),
            )
            if accepted.rowcount != 1:
                raise ValueError("Откат или подмена каталога.")
        return snapshot

    def _discover(self, client_id: str) -> dict[str, tuple[ExternalTool, VerifiedCatalog]]:
        """Заново читает каналы и исключает конфликтующие имена без автоматического выбора провайдера."""
        found: dict[str, tuple[ExternalTool, VerifiedCatalog]] = {}
        conflicts: set[str] = set()
        for kind in KINDS:
            try:
                snapshot = self._load(kind)
            except (ValueError, OSError, httpx.HTTPError, sqlite3.Error):
                _LOG.debug("connector_catalog_unavailable kind=%s", kind)
                continue
            for tool in _snapshot_tools(snapshot, client_id, self._writes):
                if tool.tool_id in found:
                    conflicts.add(tool.tool_id)
                found[tool.tool_id] = (tool, snapshot)
        for tool_id in conflicts:
            del found[tool_id]
        return found

    def available(self, client_id: str) -> dict[str, ExternalTool]:
        """Возвращает видимый владельцу каталог без кеширования между решениями."""
        return {name: pair[0] for name, pair in self._discover(client_id).items()}

    def _admit(self, kind: str, method: str, request: WireRequest, write: bool) -> None:
        """Фиксирует одно разрешение отправки или отмены до выхода за границу процесса.

        Повтор после сбоя между резервированием и вызовом допускает только сверку.
        Само содержимое аргументов здесь не сохраняется.
        """
        binding = hashlib.sha256(canonical_json(request.model_dump(
            include={"tool_id", "client_id", "provider_id", "connection_id", "digest"}
        ))).hexdigest()
        with closing(_open_sqlite(self._state)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            if not db.execute(
                "SELECT 1 FROM connector_versions WHERE kind=? AND digest=?", (kind, request.digest)
            ).fetchone():
                raise ExternalDenied("Версия каталога изменилась.")
            if write:
                row = db.execute(
                    "SELECT binding,cancelled FROM connector_sends WHERE operation_id=?", (request.operation_id,)
                ).fetchone()
                if row and row[0] != binding:
                    raise ExternalDenied("Привязка операции не совпадает.")
                if method == "execute":
                    if row:
                        raise ExternalUncertain("Отправка ранее зарезервирована.")
                    db.execute(
                        "INSERT INTO connector_sends(operation_id,binding) VALUES(?,?)", (request.operation_id, binding)
                    )
                elif not row:
                    raise ExternalDenied("Исходная операция не зарегистрирована.")
                elif method == "cancel":
                    if row[1]:
                        raise ExternalUncertain("Запрос отмены ранее зарезервирован.")
                    db.execute("UPDATE connector_sends SET cancelled=1 WHERE operation_id=?", (request.operation_id,))
            db.commit()

    def call(
        self,
        tool: ExternalTool,
        *,
        client_id: str,
        arguments: dict[str, Any],
        operation_id: str,
        method: str = "execute",
        confirmed: bool = False,
    ) -> WireResult:
        """Проверяет актуальность решения, допускает единственный вызов и проверяет ответ.

        Вызывает ExternalDenied до отправки и ExternalUncertain при возможном исполнении.
        В журнал попадают только идентификаторы маршрута, код исхода и длительность.
        """
        started = time.monotonic()
        try:
            current = self._discover(client_id).get(tool.tool_id)
            if current is None or current[0] != tool:
                raise ValueError("Каталог изменён.")
            request = WireRequest(
                tool_id=tool.tool_id, client_id=client_id, provider_id=tool.provider_id,
                connection_id=tool.connection_id, digest=tool.digest, operation_id=operation_id,
                arguments=arguments, confirmed=confirmed,
            )
            verify_request(current[1], request, method)
            body = canonical_json(request.model_dump())
            if len(body) > MAX_WIRE_BYTES:
                raise ValueError("Слишком большой запрос.")
            self._admit(tool.kind, method, request, tool.effect == "write")
        except (ValueError, TypeError, OSError, sqlite3.Error, RecursionError):
            _LOG.warning("external_call_denied")
            raise ExternalDenied("Вызов внешнего инструмента отклонён.") from None
        outcome = "uncertain"
        try:
            result = WireResult.model_validate(decode_json(self._exchange(tool.kind, method, body)))
            if result.operation_id != operation_id:
                raise ValueError("Неверная операция в ответе.")
            if result.status == "succeeded":
                validate_payload(tool.output_schema, result.data)
            elif result.data:
                raise ValueError("Недопустимые данные незавершённой операции.")
            outcome = result.status
            return result
        except (ValueError, OSError, httpx.HTTPError):
            raise ExternalUncertain("Не удалось подтвердить результат коннектора.") from None
        finally:
            _LOG.info(
                "external_tool kind=%s tool=%s revision=%d method=%s outcome=%s duration_ms=%d",
                tool.kind, tool.tool_id, current[1].catalog.revision, method, outcome,
                int((time.monotonic() - started) * 1000),
            )
