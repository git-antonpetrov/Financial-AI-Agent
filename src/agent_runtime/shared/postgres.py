"""Подключение к PostgreSQL рантайма, транзакции и проверка переноса старого состояния."""

from __future__ import annotations

from datetime import UTC, datetime
from functools import lru_cache
import hashlib
import os
from pathlib import Path
import stat
import tempfile
from typing import Any, TYPE_CHECKING

import psycopg2
from psycopg2 import (
    DatabaseError as DatabaseError,
    Error as PostgresError,
    IntegrityError as IntegrityError,
    OperationalError,
)
from psycopg2.extensions import TRANSACTION_STATUS_IDLE, new_type, register_type
from psycopg2.extras import DictCursor, DictRow as Row  # noqa: F401

if TYPE_CHECKING:
    from ..privacy.store import StateCipher

SCHEMAS = "conversations,checkpoints,jobs,privacy,operations,confirmations,connectors,analytics,security"


def state_locator() -> str:
    """Задаёт базовый путь файлов ключей. База выбирается только настройками PostgreSQL."""
    return "/app/keys/runtime"


def _connect(state: str | Path) -> psycopg2.extensions.connection:
    """Открывает отдельную TLS-сессию роли рантайма с проверкой имени сервера."""
    try:
        for key in ("AGENT_RUNTIME_DB_HOST", "AGENT_RUNTIME_DB_PASSWORD", "AGENT_RUNTIME_DB_CA"):
            if not os.environ[key].strip():
                raise ValueError
        return psycopg2.connect(
            host=os.environ["AGENT_RUNTIME_DB_HOST"],
            port=int(os.getenv("AGENT_RUNTIME_DB_PORT", "5432")),
            dbname=os.getenv("AGENT_RUNTIME_DB_NAME", "runtime_db"),
            user=os.getenv("AGENT_RUNTIME_DB_USER", "runtime_app"),
            password=os.environ["AGENT_RUNTIME_DB_PASSWORD"],
            sslmode="verify-full",
            sslrootcert=os.environ["AGENT_RUNTIME_DB_CA"],
            connect_timeout=5,
            application_name="agent_runtime",
            options=f"-c search_path={SCHEMAS} -c lock_timeout=30000 -c synchronous_commit=on",
        )
    except (KeyError, ValueError, PostgresError):
        raise OperationalError("Проверь настройки и доступность PostgreSQL рантайма.") from None


class Connection:
    """Сессия с автокоммитом отдельных запросов и явными границами транзакций."""

    def __init__(self, raw: psycopg2.extensions.connection) -> None:
        self._raw = raw
        raw.autocommit = True
        binary = new_type(
            (17,), "BYTES", lambda value, cur: bytes(psycopg2.BINARY(value, cur)) if value is not None else None
        )
        register_type(binary, raw)

    def execute(self, query: str, params: Any = None) -> DictCursor:
        """Выполняет запрос с параметрами драйвера."""
        cursor = self._raw.cursor(cursor_factory=DictCursor)
        cursor.execute(query, params)
        return cursor

    def executemany(self, query: str, params: Any) -> None:
        """Выполняет параметризованные записи на текущем соединении."""
        with self._raw.cursor() as cursor:
            cursor.executemany(query, params)

    @property
    def in_transaction(self) -> bool:
        """Показывает, требуется ли завершить транзакцию."""
        return self._raw.get_transaction_status() != TRANSACTION_STATUS_IDLE

    def begin_write(self, namespace: str) -> None:
        """Сериализует составные изменения одного журнала до COMMIT либо ROLLBACK."""
        self.execute("BEGIN")
        try:
            self.execute("SELECT pg_advisory_xact_lock(hashtextextended(current_schema() || %s, 0))", (namespace,))
        except BaseException:
            self.rollback()
            raise

    def commit(self) -> None:
        """Фиксирует явную транзакцию."""
        self.execute("COMMIT")

    def rollback(self) -> None:
        """Откатывает явную транзакцию."""
        self.execute("ROLLBACK")

    def close(self) -> None:
        """Освобождает сессию и её блокировки."""
        self._raw.close()

    def __enter__(self) -> Connection:
        self.execute("BEGIN")
        return self

    def __exit__(self, typ: Any, *args: Any) -> None:
        if typ is None:
            self.commit()
        else:
            self.rollback()


@lru_cache(maxsize=4)
def _digest(path: Path, identity: tuple[int, ...]) -> str:
    """Хеширует старое состояние один раз до смены файла."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        result = hashlib.file_digest(stream, "sha256").hexdigest()
        current = os.fstat(stream.fileno())
        if identity != (current.st_ino, current.st_size, current.st_mtime_ns, current.st_ctime_ns):
            raise OperationalError("Исходный файл изменился при проверке переноса.")
        return result


def _check_legacy(db: Connection) -> None:
    """Запрещает работу с пустой БД до подтверждённого переноса имеющихся данных."""
    path = Path(os.environ.get("AGENT_RUNTIME_LEGACY_STATE", "/legacy-state/agent_runtime.db"))
    for suffix in ("-wal", "-journal"):
        try:
            journal = Path(f"{path}{suffix}").lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(journal.st_mode) or journal.st_size:
            raise OperationalError("Сначала штатно останови старый рантайм и заверши запись журнала.")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode):
        raise OperationalError("Для переноса состояния требуется обычный файл.")
    digest = _digest(path, (info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))
    if not db.execute("SELECT 1 FROM sqlite_imports WHERE source_digest=%s", (digest,)).fetchone():
        raise OperationalError("Требуется перенос предыдущего состояния рантайма.")


def open_postgres(state: str | Path = "runtime", *, for_import: bool = False) -> Connection:
    """Проверяет версию схемы перед доступом к прикладным данным."""
    db = Connection(_connect(state))
    try:
        if [row[0] for row in db.execute("SELECT version FROM schema_migrations ORDER BY version")] != [1, 2]:
            raise OperationalError("Несовместимая версия схемы PostgreSQL рантайма.")
        if not for_import:
            _check_legacy(db)
        return db
    except BaseException:
        db.close()
        raise


def resolve_state_cipher(db_path: str | Path, *, key_file: str | Path | None = None) -> StateCipher:
    """Сверяет ключ приложения с сохранённым проверочным значением."""
    from ..privacy.store import PrivacyStore

    with PrivacyStore(db_path, key_file=key_file) as store:
        return store.state_cipher


_PROTECTED_POSIX_DIRS: tuple[str, ...] = (
    "/",
    "/tmp",
    "/var",
    "/var/tmp",
    "/dev",
    "/dev/shm",
    "/run",
    "/etc",
    "/usr",
    "/home",
    "/root",
)


def _should_restrict_directory(directory: Path, *, existed_before: bool) -> bool:
    """Определяет, безопасно ли сузить права каталога БД до ``0o700``."""
    resolved = directory.resolve()
    if resolved == resolved.parent:
        return False
    if resolved == Path.home().resolve() or resolved == Path(tempfile.gettempdir()).resolve():
        return False
    if existed_before and resolved == Path.cwd().resolve():
        return False
    if os.name == "posix":
        protected = {Path(item).resolve() for item in _PROTECTED_POSIX_DIRS}
        if resolved in protected:
            return False
        st = resolved.stat()
        if st.st_mode & stat.S_ISVTX:
            return False
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            return False
    return True


def _rollback_if_active(conn: Connection) -> None:
    """Откатывает транзакцию PostgreSQL только при наличии активной транзакции."""
    if conn.in_transaction:
        conn.execute("ROLLBACK")


def _parse_iso_utc(raw: str | None) -> datetime | None:
    """Разбирает строку времени ISO-8601 и нормализует её в часовой пояс UTC."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        parsed = datetime.fromisoformat(raw.strip())
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _now_iso() -> str:
    """Возвращает текущее время UTC в формате ISO-8601."""
    return datetime.now(UTC).isoformat()
