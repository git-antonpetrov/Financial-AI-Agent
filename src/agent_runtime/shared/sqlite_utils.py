"""Содержит низкоуровневые помощники открытия SQLite, ограничения прав файлов и работы со временем UTC."""

from __future__ import annotations

from datetime import UTC, datetime
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..privacy.store import StateCipher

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


def _resolve_file_db_path(path: str | Path) -> Path | None:
    """Возвращает путь к файлу SQLite или ``None`` для базы в памяти и отклоняет ``file:`` URI."""
    raw = str(path)
    if raw.strip().lower().startswith("file:"):
        raise ValueError("URI SQLite с префиксом file: не поддерживаются.")
    if raw == ":memory:":
        return None
    return Path(path).resolve()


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


def _restrict_sqlite_files(target: Path | None) -> None:
    """Выставляет права ``0o600`` на файл SQLite, WAL, SHM и откатный журнал."""
    if target is None:
        return
    os.chmod(target, 0o600)
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            os.chmod(Path(f"{target}{suffix}"), 0o600)
        except FileNotFoundError:
            continue


def _open_sqlite(path: str | Path) -> sqlite3.Connection:
    """Открывает соединение SQLite, создаёт каталог с правами ``0o700`` и включает WAL для файловой БД."""
    raw = str(path)
    target = _resolve_file_db_path(path)
    if target is not None:
        parent = target.parent
        missing_dirs: list[Path] = []
        cursor = parent
        while not cursor.exists():
            missing_dirs.append(cursor)
            if cursor.parent == cursor:
                break
            cursor = cursor.parent
        for directory in reversed(missing_dirs):
            directory.mkdir(mode=0o700, exist_ok=True)
            if _should_restrict_directory(directory, existed_before=False):
                os.chmod(directory, 0o700)
        if not missing_dirs and _should_restrict_directory(parent, existed_before=True):
            os.chmod(parent, 0o700)
        if os.name == "posix" and not target.exists():
            fd = os.open(target, os.O_RDWR | os.O_CREAT, 0o600)
            os.close(fd)
        if target.exists():
            os.chmod(target, 0o600)
    conn = sqlite3.connect(raw, check_same_thread=False, timeout=30.0, isolation_level=None)
    try:
        conn.execute("PRAGMA mmap_size = 0;")
        conn.execute("PRAGMA busy_timeout=5000")
        if target is not None:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            _restrict_sqlite_files(target)
    except Exception:
        conn.close()
        raise
    return conn


def resolve_state_cipher(db_path: str | Path, *, key_file: str | Path | None = None) -> StateCipher:
    """Возвращает ``StateCipher`` для файловой БД по общему ключу или эфемерный для ``:memory:``.

    Аргументы:
        db_path: Путь к файлу SQLite или ``:memory:``.
        key_file: Необязательный явный путь к файлу ключа ПДн.

    Возвращает:
        Инициализированный экземпляр ``StateCipher``.

    Вызывает:
        ValueError: Передан неподдерживаемый ``file:`` URI.
        PrivacyKeyError: Нарушена проверка целостности или прав доступа к ключу ПДн.
        PrivacyStorageError: Не удалось открыть или проверить таблицу ключей SQLite.
    """
    from ..privacy.store import PrivacyKeyring, PrivacyStore, StateCipher

    target = _resolve_file_db_path(db_path)
    if target is None:
        return StateCipher(PrivacyKeyring.ephemeral().state_enc_key)
    store = PrivacyStore(target, key_file=key_file)
    try:
        return store.state_cipher
    finally:
        store.close()


def _rollback_if_active(conn: sqlite3.Connection) -> None:
    """Откатывает транзакцию SQLite только при наличии активной транзакции."""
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
