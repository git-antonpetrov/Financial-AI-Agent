"""Реализует постоянный SQLite-checkpointer LangGraph без pickle-десериализации."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterator, Sequence
from contextlib import AbstractContextManager, nullcontext
from pathlib import Path
import random
import threading
from types import TracebackType
from typing import TYPE_CHECKING, Any

from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    get_checkpoint_id,
    get_checkpoint_metadata,
    writes_sort_key,
)
from langgraph.checkpoint.serde.base import SerializerProtocol
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer

from ..privacy.errors import PrivacyStorageError
from . import sqlite_utils
from .thread_lock import lock_sqlite_thread

if TYPE_CHECKING:
    from langchain_core.runnables import RunnableConfig

    from ..privacy.store import StateCipher

_ENC_TYPE_PREFIX = "enc:v1:"


def _reject_pickle_type(type_name: Any) -> None:
    """Отклоняет любые типы сериализации формата ``pickle`` до чтения и расшифровки."""
    if type_name == "pickle" or (isinstance(type_name, str) and type_name.endswith(":pickle")):
        raise ValueError("Десериализация формата pickle запрещена.")


class SqliteCheckpointSaver(BaseCheckpointSaver[str]):
    """Сохраняет контрольные точки LangGraph в SQLite без pickle-десериализации."""

    def __init__(
        self,
        path: str | Path = ":memory:",
        *,
        serde: SerializerProtocol | None = None,
        state_cipher: StateCipher | None = None,
    ) -> None:
        """Инициализирует таблицы контрольных точек, шифратор состояния и безопасный сериализатор.

        Аргументы:
            path: Путь к файлу SQLite или ``:memory:``.
            serde: Необязательный сериализатор; по умолчанию ``JsonPlusSerializer(pickle_fallback=False)``.
            state_cipher: Необязательный шифратор ``StateCipher`` для защиты колонок SQLite.

        Побочные эффекты:
            Создаёт таблицы контрольных точек, инициализирует ключ шифрования и ограничивает права доступа.
        """
        effective_serde = serde or JsonPlusSerializer(pickle_fallback=False, allowed_msgpack_modules=None)
        super().__init__(serde=effective_serde)
        self._lock = threading.RLock()
        self._db_path = sqlite_utils._resolve_file_db_path(path)
        self._state_cipher = (
            state_cipher if state_cipher is not None else sqlite_utils.resolve_state_cipher(path)
        )
        self._conn = sqlite_utils._open_sqlite(path)
        self._closed = False
        try:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoints (
                    thread_id TEXT NOT NULL,
                    checkpoint_ns TEXT NOT NULL DEFAULT '',
                    checkpoint_id TEXT NOT NULL,
                    parent_checkpoint_id TEXT,
                    type TEXT NOT NULL,
                    checkpoint BLOB NOT NULL,
                    metadata_type TEXT NOT NULL,
                    metadata BLOB NOT NULL,
                    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoint_blobs (
                    thread_id TEXT NOT NULL,
                    checkpoint_ns TEXT NOT NULL DEFAULT '',
                    channel TEXT NOT NULL,
                    version TEXT NOT NULL,
                    type TEXT NOT NULL,
                    blob BLOB,
                    PRIMARY KEY (thread_id, checkpoint_ns, channel, version)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoint_writes (
                    thread_id TEXT NOT NULL,
                    checkpoint_ns TEXT NOT NULL DEFAULT '',
                    checkpoint_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    idx INTEGER NOT NULL,
                    channel TEXT NOT NULL,
                    type TEXT NOT NULL,
                    blob BLOB NOT NULL,
                    task_path TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, idx)
                )
                """
            )
            sqlite_utils._restrict_sqlite_files(self._db_path)
        except BaseException:
            self._conn.close()
            raise

    @property
    def db_path(self) -> Path | None:
        """Возвращает канонический путь к файлу SQLite либо ``None`` для БД в памяти."""
        return self._db_path

    def lock_thread(self, thread_id: str) -> AbstractContextManager[None]:
        """Сериализует чтение и запись графа одного потока файловой БД между процессами.

        Аргументы:
            thread_id: Идентификатор потока диалога.

        Возвращает:
            Контекстный менеджер блокировки ОС либо пустой контекст для БД в памяти.
        """
        if self._db_path is None:
            return nullcontext()
        return lock_sqlite_thread(self._db_path, thread_id)

    def __enter__(self) -> "SqliteCheckpointSaver":
        """Поддерживает контекстный менеджер для закрытия соединения SQLite.

        Возвращает:
            Текущий экземпляр ``SqliteCheckpointSaver``.
        """
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Закрывает соединение SQLite при выходе из блока ``with``.

        Аргументы:
            exc_type: Класс возникшего исключения или ``None``.
            exc_value: Экземпляр исключения или ``None``.
            traceback: Трассировка исключения или ``None``.
        """
        self.close()

    def close(self) -> None:
        """Закрывает соединение SQLite, если оно ещё открыто."""
        with self._lock:
            if not self._closed:
                try:
                    sqlite_utils._restrict_sqlite_files(self._db_path)
                finally:
                    self._conn.close()
                    self._closed = True

    def get_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        """Возвращает сохранённую контрольную точку по конфигурации или последнюю для потока.

        Аргументы:
            config: Конфигурация запуска с ключом ``configurable.thread_id``.

        Возвращает:
            Кортеж ``CheckpointTuple`` или ``None``, если точка не найдена.

        Вызывает:
            ValueError: В БД встречен запрещённый формат сериализации ``pickle``.
        """
        thread_id = str(config["configurable"]["thread_id"])
        checkpoint_ns = str(config["configurable"].get("checkpoint_ns", ""))
        checkpoint_id = get_checkpoint_id(config)
        with self._lock:
            if checkpoint_id:
                row = self._conn.execute(
                    """
                    SELECT checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata_type, metadata
                    FROM checkpoints
                    WHERE thread_id = ? AND checkpoint_ns = ? AND checkpoint_id = ?
                    """,
                    (thread_id, checkpoint_ns, checkpoint_id),
                ).fetchone()
            else:
                row = self._conn.execute(
                    """
                    SELECT checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata_type, metadata
                    FROM checkpoints
                    WHERE thread_id = ? AND checkpoint_ns = ?
                    ORDER BY checkpoint_id DESC
                    LIMIT 1
                    """,
                    (thread_id, checkpoint_ns),
                ).fetchone()
            if row is None:
                return None

            resolved_id, parent_id, ckpt_type, ckpt_blob, meta_type, meta_blob = row
            row_key = f"{thread_id}|{checkpoint_ns}|{resolved_id}"
            checkpoint_: Checkpoint = self._loads_safe(
                ckpt_type,
                ckpt_blob,
                table="checkpoints.checkpoint",
                row_key=row_key,
                client_id=thread_id,
            )
            metadata: CheckpointMetadata = self._loads_safe(
                meta_type,
                meta_blob,
                table="checkpoints.metadata",
                row_key=row_key,
                client_id=thread_id,
            )
            channel_values = self._load_blobs(thread_id, checkpoint_ns, checkpoint_["channel_versions"])
            pending_writes = self._load_ordered_writes(thread_id, checkpoint_ns, resolved_id)
            resolved_config: RunnableConfig = (
                config
                if checkpoint_id
                else {
                    "configurable": {
                        "thread_id": thread_id,
                        "checkpoint_ns": checkpoint_ns,
                        "checkpoint_id": resolved_id,
                    }
                }
            )
            parent_config: RunnableConfig | None = (
                {
                    "configurable": {
                        "thread_id": thread_id,
                        "checkpoint_ns": checkpoint_ns,
                        "checkpoint_id": parent_id,
                    }
                }
                if parent_id
                else None
            )
            return CheckpointTuple(
                config=resolved_config,
                checkpoint={**checkpoint_, "channel_values": channel_values},
                metadata=metadata,
                parent_config=parent_config,
                pending_writes=pending_writes,
            )

    def list(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> Iterator[CheckpointTuple]:
        """Перечисляет контрольные точки в обратном порядке с фильтрацией по метаданным и границе.

        Аргументы:
            config: Необязательная конфигурация фильтрации по потоку и пространству имён.
            filter: Необязательный фильтр по ключам метаданных.
            before: Необязательная верхняя граница ``checkpoint_id``.
            limit: Максимальное количество возвращаемых точек.

        Возвращает:
            Итератор по объектам ``CheckpointTuple``.

        Вызывает:
            ValueError: В БД встречен запрещённый формат сериализации ``pickle``.
        """
        clauses: list[str] = []
        params: list[Any] = []
        if config is not None:
            clauses.append("thread_id = ?")
            params.append(str(config["configurable"]["thread_id"]))
            if "checkpoint_ns" in config["configurable"]:
                clauses.append("checkpoint_ns = ?")
                params.append(str(config["configurable"]["checkpoint_ns"]))
            if config_checkpoint_id := get_checkpoint_id(config):
                clauses.append("checkpoint_id = ?")
                params.append(config_checkpoint_id)
        if before is not None and (before_id := get_checkpoint_id(before)):
            clauses.append("checkpoint_id < ?")
            params.append(before_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        results: list[CheckpointTuple] = []
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id,
                       type, checkpoint, metadata_type, metadata
                FROM checkpoints
                {where_sql}
                ORDER BY checkpoint_id DESC
                """,
                params,
            ).fetchall()

            remaining = limit
            for row in rows:
                thread_id, checkpoint_ns, checkpoint_id, parent_id, ckpt_type, ckpt_blob, meta_type, meta_blob = row
                _reject_pickle_type(ckpt_type)
                _reject_pickle_type(meta_type)
                row_key = f"{thread_id}|{checkpoint_ns}|{checkpoint_id}"
                metadata = self._loads_safe(
                    meta_type,
                    meta_blob,
                    table="checkpoints.metadata",
                    row_key=row_key,
                    client_id=thread_id,
                )
                if filter and not all(metadata.get(key) == value for key, value in filter.items()):
                    continue
                if remaining is not None:
                    if remaining <= 0:
                        break
                    remaining -= 1
                checkpoint_: Checkpoint = self._loads_safe(
                    ckpt_type,
                    ckpt_blob,
                    table="checkpoints.checkpoint",
                    row_key=row_key,
                    client_id=thread_id,
                )
                channel_values = self._load_blobs(thread_id, checkpoint_ns, checkpoint_["channel_versions"])
                pending_writes = self._load_ordered_writes(thread_id, checkpoint_ns, checkpoint_id)
                results.append(
                    CheckpointTuple(
                        config={
                            "configurable": {
                                "thread_id": thread_id,
                                "checkpoint_ns": checkpoint_ns,
                                "checkpoint_id": checkpoint_id,
                            }
                        },
                        checkpoint={**checkpoint_, "channel_values": channel_values},
                        metadata=metadata,
                        parent_config=(
                            {
                                "configurable": {
                                    "thread_id": thread_id,
                                    "checkpoint_ns": checkpoint_ns,
                                    "checkpoint_id": parent_id,
                                }
                            }
                            if parent_id
                            else None
                        ),
                        pending_writes=pending_writes,
                    )
                )
        yield from results

    def put(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        """Сохраняет контрольную точку и новые версии каналов в одной транзакции SQLite.

        Аргументы:
            config: Конфигурация потока и родительской точки.
            checkpoint: Снимок состояния графа.
            metadata: Метаданные шага выполнения.
            new_versions: Новые версии изменённых каналов.

        Возвращает:
            Обновлённую конфигурацию с новым ``checkpoint_id``.
        """
        copied = dict(checkpoint)
        thread_id = str(config["configurable"]["thread_id"])
        checkpoint_ns = str(config["configurable"].get("checkpoint_ns", ""))
        parent_checkpoint_id = config["configurable"].get("checkpoint_id")
        raw_values = copied.pop("channel_values", {})
        values: dict[str, Any] = dict(raw_values) if isinstance(raw_values, dict) else {}

        checkpoint_id = str(copied["id"])
        row_key = f"{thread_id}|{checkpoint_ns}|{checkpoint_id}"
        raw_ckpt_type, raw_ckpt_blob = self.serde.dumps_typed(copied)
        ckpt_type, ckpt_blob = self._encrypt_typed(
            raw_ckpt_type,
            raw_ckpt_blob,
            table="checkpoints.checkpoint",
            row_key=row_key,
            client_id=thread_id,
        )
        raw_meta_type, raw_meta_blob = self.serde.dumps_typed(get_checkpoint_metadata(config, metadata))
        meta_type, meta_blob = self._encrypt_typed(
            raw_meta_type,
            raw_meta_blob,
            table="checkpoints.metadata",
            row_key=row_key,
            client_id=thread_id,
        )
        encoded_blobs: list[tuple[str, str, str, bytes]] = []
        for channel, version in new_versions.items():
            version_str = str(version)
            if channel in values:
                raw_blob_type, raw_blob_bytes = self.serde.dumps_typed(values[channel])
                blob_type, blob_bytes = self._encrypt_typed(
                    raw_blob_type,
                    raw_blob_bytes,
                    table="checkpoint_blobs.blob",
                    row_key=f"{thread_id}|{checkpoint_ns}|{channel}|{version_str}",
                    client_id=thread_id,
                )
            else:
                blob_type, blob_bytes = ("empty", b"")
            encoded_blobs.append((channel, version_str, blob_type, blob_bytes))

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for channel, version_str, blob_type, blob_bytes in encoded_blobs:
                    self._conn.execute(
                        """
                        INSERT OR REPLACE INTO checkpoint_blobs (thread_id, checkpoint_ns, channel, version, type, blob)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (thread_id, checkpoint_ns, channel, version_str, blob_type, blob_bytes),
                    )
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO checkpoints (
                        thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id,
                        type, checkpoint, metadata_type, metadata
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        thread_id,
                        checkpoint_ns,
                        checkpoint_id,
                        parent_checkpoint_id,
                        ckpt_type,
                        ckpt_blob,
                        meta_type,
                        meta_blob,
                    ),
                )
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
            except Exception:
                sqlite_utils._rollback_if_active(self._conn)
                raise

        return {
            "configurable": {
                "thread_id": thread_id,
                "checkpoint_ns": checkpoint_ns,
                "checkpoint_id": copied["id"],
            }
        }

    def put_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        """Сохраняет промежуточные записи узлов с соблюдением порядка и идемпотентности.

        Аргументы:
            config: Конфигурация потока и контрольной точки.
            writes: Последовательность пар ``(канал, значение)``.
            task_id: Идентификатор задачи LangGraph.
            task_path: Необязательный путь вложенной задачи.
        """
        thread_id = str(config["configurable"]["thread_id"])
        checkpoint_ns = str(config["configurable"].get("checkpoint_ns", ""))
        checkpoint_id = str(config["configurable"]["checkpoint_id"])

        encoded_writes: list[tuple[int, str, str, bytes]] = []
        for idx, (channel, value) in enumerate(writes):
            mapped_idx = WRITES_IDX_MAP.get(channel, idx)
            raw_write_type, raw_write_blob = self.serde.dumps_typed(value)
            write_type, write_blob = self._encrypt_typed(
                raw_write_type,
                raw_write_blob,
                table="checkpoint_writes.value",
                row_key=f"{thread_id}|{checkpoint_ns}|{checkpoint_id}|{task_id}|{mapped_idx}",
                client_id=thread_id,
            )
            encoded_writes.append((mapped_idx, channel, write_type, write_blob))

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for mapped_idx, channel, write_type, write_blob in encoded_writes:
                    sql = (
                        """
                        INSERT OR IGNORE INTO checkpoint_writes (
                            thread_id, checkpoint_ns, checkpoint_id, task_id, idx, channel, type, blob, task_path
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """
                        if mapped_idx >= 0
                        else """
                        INSERT OR REPLACE INTO checkpoint_writes (
                            thread_id, checkpoint_ns, checkpoint_id, task_id, idx, channel, type, blob, task_path
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """
                    )
                    self._conn.execute(
                        sql,
                        (
                            thread_id,
                            checkpoint_ns,
                            checkpoint_id,
                            task_id,
                            mapped_idx,
                            channel,
                            write_type,
                            write_blob,
                            task_path,
                        ),
                    )
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
            except Exception:
                sqlite_utils._rollback_if_active(self._conn)
                raise

    def delete_thread(self, thread_id: str) -> None:
        """Удаляет все контрольные точки, блобы и записи указанного потока.

        Аргументы:
            thread_id: Идентификатор очищаемого потока диалога.
        """
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM checkpoints WHERE thread_id = ?", (thread_id,))
                self._conn.execute("DELETE FROM checkpoint_blobs WHERE thread_id = ?", (thread_id,))
                self._conn.execute("DELETE FROM checkpoint_writes WHERE thread_id = ?", (thread_id,))
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
            except Exception:
                sqlite_utils._rollback_if_active(self._conn)
                raise

    def get_next_version(self, current: str | None, channel: None) -> str:
        """Формирует монотонно возрастающую строковую версию канала.

        Аргументы:
            current: Текущая строка версии канала или ``None``.
            channel: Неиспользуемый аргумент интерфейса LangGraph.

        Возвращает:
            Новую лексикографически возрастающую строку версии.
        """
        if current is None:
            current_v = 0
        elif isinstance(current, int):
            current_v = current
        else:
            current_v = int(str(current).split(".")[0])
        next_v = current_v + 1
        next_h = random.random()
        return f"{next_v:032}.{next_h:016}"

    async def aget_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        """Асинхронно возвращает контрольную точку в рабочем потоке."""
        return await asyncio.to_thread(self.get_tuple, config)

    async def alist(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> AsyncIterator[CheckpointTuple]:
        """Асинхронно перечисляет контрольные точки в рабочем потоке."""
        items = await asyncio.to_thread(lambda: list(self.list(config, filter=filter, before=before, limit=limit)))
        for item in items:
            yield item

    async def aput(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        """Асинхронно сохраняет контрольную точку в рабочем потоке."""
        return await asyncio.to_thread(self.put, config, checkpoint, metadata, new_versions)

    async def aput_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        """Асинхронно сохраняет промежуточные записи узлов в рабочем потоке."""
        await asyncio.to_thread(self.put_writes, config, writes, task_id, task_path)

    async def adelete_thread(self, thread_id: str) -> None:
        """Асинхронно удаляет все данные потока из SQLite."""
        await asyncio.to_thread(self.delete_thread, thread_id)

    def _encrypt_typed(
        self,
        type_name: str,
        payload: bytes,
        *,
        table: str,
        row_key: str,
        client_id: str,
    ) -> tuple[str, bytes]:
        """Шифрует сериализованные байты контрольной точки с привязкой к таблице и потоку."""
        if type_name == "pickle" or "pickle" in str(type_name).lower():
            raise ValueError("Сериализация формата pickle запрещена.")
        encrypted = self._state_cipher.encrypt_bytes(
            payload,
            table=table,
            row_key=row_key,
            client_id=client_id,
        )
        return f"{_ENC_TYPE_PREFIX}{type_name}", encrypted

    def _loads_safe(
        self,
        type_name: str,
        payload: bytes,
        *,
        table: str,
        row_key: str,
        client_id: str,
    ) -> Any:
        """Отклоняет ``pickle``, расшифровывает состояние с проверкой AAD и десериализует данные."""
        _reject_pickle_type(type_name)
        if not isinstance(type_name, str):
            raise PrivacyStorageError("Некорректный тип сохранённой контрольной точки.")
        if not type_name.startswith(_ENC_TYPE_PREFIX):
            if self._state_cipher.legacy_compat and type_name in ("json", "msgpack"):
                return self.serde.loads_typed((type_name, payload))
            raise PrivacyStorageError("Обнаружено незашифрованное состояние контрольной точки.")
        inner_type = type_name[len(_ENC_TYPE_PREFIX) :]
        if not inner_type:
            raise PrivacyStorageError("Некорректный формат типа зашифрованной контрольной точки.")
        _reject_pickle_type(inner_type)
        decrypted = self._state_cipher.decrypt_bytes(
            payload,
            table=table,
            row_key=row_key,
            client_id=client_id,
        )
        return self.serde.loads_typed((inner_type, decrypted))

    def _load_blobs(self, thread_id: str, checkpoint_ns: str, versions: ChannelVersions) -> dict[str, Any]:
        """Загружает и расшифровывает непустые значения каналов для версий контрольной точки."""
        result: dict[str, Any] = {}
        for channel, version in versions.items():
            version_str = str(version)
            row = self._conn.execute(
                """
                SELECT type, blob
                FROM checkpoint_blobs
                WHERE thread_id = ? AND checkpoint_ns = ? AND channel = ? AND version = ?
                """,
                (thread_id, checkpoint_ns, channel, version_str),
            ).fetchone()
            if row is None or row[0] == "empty":
                continue
            result[channel] = self._loads_safe(
                row[0],
                row[1],
                table="checkpoint_blobs.blob",
                row_key=f"{thread_id}|{checkpoint_ns}|{channel}|{version_str}",
                client_id=thread_id,
            )
        return result

    def _load_ordered_writes(
        self,
        thread_id: str,
        checkpoint_ns: str,
        checkpoint_id: str,
    ) -> list[tuple[str, str, Any]]:
        """Загружает, расшифровывает и сортирует отложенные записи узлов в порядке ``writes_sort_key``."""
        rows = self._conn.execute(
            """
            SELECT task_id, idx, channel, type, blob, task_path
            FROM checkpoint_writes
            WHERE thread_id = ? AND checkpoint_ns = ? AND checkpoint_id = ?
            """,
            (thread_id, checkpoint_ns, checkpoint_id),
        ).fetchall()
        ordered = sorted(rows, key=lambda item: writes_sort_key(item[5], item[0], item[1]))
        return [
            (
                task_id,
                channel,
                self._loads_safe(
                    write_type,
                    write_blob,
                    table="checkpoint_writes.value",
                    row_key=f"{thread_id}|{checkpoint_ns}|{checkpoint_id}|{task_id}|{idx}",
                    client_id=thread_id,
                ),
            )
            for task_id, idx, channel, write_type, write_blob, _ in ordered
        ]
