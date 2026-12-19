"""Хранит привязку владельцев диалоговых потоков (``operations.thread_owners``) в памяти и в PostgreSQL."""

from __future__ import annotations

from pathlib import Path
import threading
from types import TracebackType
from typing import Protocol, runtime_checkable

from . import postgres


@runtime_checkable
class ThreadOwnerStore(Protocol):
    """Определяет контракт хранилища владельцев диалоговых потоков."""

    def claim_thread_owner(self, thread_id: str, client_id: str | None) -> bool:
        """Атомарно закрепляет первого владельца ``thread_id`` и отклоняет чужой доступ.

        Аргументы:
            thread_id: Идентификатор потока диалога.
            client_id: Идентификатор клиента-владельца или ``None``.

        Возвращает:
            ``True``, если поток закреплён впервые или уже принадлежит этому владельцу.
        """


class InMemoryThreadOwnerStore:
    """Хранит привязку владельцев диалоговых потоков в памяти процесса."""

    def __init__(self) -> None:
        """Инициализирует потокобезопасный словарь владельцев потоков."""
        self._lock = threading.RLock()
        self._thread_owners: dict[str, str | None] = {}

    def claim_thread_owner(self, thread_id: str, client_id: str | None) -> bool:
        """Атомарно закрепляет первого владельца ``thread_id`` в памяти процесса.

        Аргументы:
            thread_id: Идентификатор потока диалога.
            client_id: Идентификатор клиента-владельца или ``None``.

        Возвращает:
            ``True``, если поток закреплён за этим владельцем, иначе ``False``.
        """
        with self._lock:
            if thread_id in self._thread_owners:
                return self._thread_owners[thread_id] == client_id
            self._thread_owners[thread_id] = client_id
            return True


class PostgresThreadOwnerStore:
    """Хранит привязку владельцев диалоговых потоков в таблице ``operations.thread_owners``."""

    def __init__(self, path: str | Path | None = None) -> None:
        """Открывает соединение с мигрированной БД рантайма.

        Аргументы:
            path: Необязательный путь к базе ключей; при ``None`` используется ``postgres.state_locator()``.
        """
        self._lock = threading.RLock()
        resolved = postgres.state_locator() if path is None else path
        self._db_path = resolved
        self._conn = postgres.open_postgres(resolved)
        self._closed = False

    @property
    def db_path(self) -> str | Path:
        """Возвращает идентификатор хранилища для привязки privacy к той же БД."""
        return self._db_path

    def __enter__(self) -> PostgresThreadOwnerStore:
        """Поддерживает контекстный менеджер для гарантированного закрытия соединения.

        Возвращает:
            Текущий экземпляр ``PostgresThreadOwnerStore``.
        """
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Закрывает соединение PostgreSQL при выходе из блока ``with``.

        Аргументы:
            exc_type: Класс возникшего исключения или ``None``.
            exc_value: Экземпляр исключения или ``None``.
            traceback: Трассировка исключения или ``None``.
        """
        self.close()

    def close(self) -> None:
        """Закрывает соединение PostgreSQL, если оно ещё открыто."""
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def claim_thread_owner(self, thread_id: str, client_id: str | None) -> bool:
        """Атомарно закрепляет первого владельца ``thread_id`` в таблице ``thread_owners``.

        Аргументы:
            thread_id: Идентификатор потока диалога.
            client_id: Идентификатор клиента-владельца или ``None``.

        Возвращает:
            ``True``, если поток закреплён за этим владельцем, иначе ``False``.
        """
        with self._lock:
            self._conn.begin_write("operations")
            try:
                self._conn.execute(
                    "INSERT INTO thread_owners (thread_id, client_id, created_at) "
                    "VALUES (%s, %s, %s) ON CONFLICT (thread_id) DO NOTHING",
                    (thread_id, client_id, postgres._now_iso()),
                )
                row = self._conn.execute(
                    "SELECT client_id FROM thread_owners WHERE thread_id = %s",
                    (thread_id,),
                ).fetchone()
                self._conn.commit()
                return row is not None and row[0] == client_id
            except BaseException:
                postgres._rollback_if_active(self._conn)
                raise


__all__ = [
    "InMemoryThreadOwnerStore",
    "PostgresThreadOwnerStore",
    "ThreadOwnerStore",
]
