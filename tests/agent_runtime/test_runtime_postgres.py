"""Контракт PostgreSQL рантайма без подключения к действующей базе."""

from contextlib import closing
from hashlib import sha256
from pathlib import Path

import pytest

from src.agent_runtime.storage import postgres
from src.agent_runtime.storage.thread_lock import lock_postgres_thread


def test_old_data_requires_matching_import(monkeypatch, tmp_path: Path):
    """До импорта запрещены запись новых ключей и запуск с пустой очередью."""
    source = tmp_path / "legacy.db"
    monkeypatch.setenv("AGENT_RUNTIME_LEGACY_STATE", str(source))
    source.write_bytes(b"example")
    with pytest.raises(postgres.OperationalError, match="перенос"):
        postgres.open_postgres()
    with closing(postgres.open_postgres(for_import=True)) as db:
        assert not db.execute("SELECT * FROM privacy_keys").fetchone()
        db.execute("INSERT INTO sqlite_imports VALUES (%s, 0)", (sha256(source.read_bytes()).hexdigest(),))
    postgres.open_postgres().close()
    source.write_bytes(b"changed source")
    with pytest.raises(postgres.OperationalError, match="перенос"):
        postgres.open_postgres()


@pytest.mark.parametrize("suffix", ["-wal", "-journal"])
def test_unfinished_journal_prevents_start(suffix, monkeypatch, tmp_path):
    """Запрещает старт даже при отсутствии основного файла."""
    monkeypatch.setenv("AGENT_RUNTIME_LEGACY_STATE", str(tmp_path / "legacy.db"))
    (tmp_path / ("legacy.db" + suffix)).write_bytes(b"pending")
    with pytest.raises(postgres.OperationalError, match="журнал"):
        postgres.open_postgres()


def test_unsupported_schema_prevents_start():
    """Доступ к новому формату данных из старого кода закрыт."""
    with closing(postgres.open_postgres()) as db:
        db.execute("INSERT INTO schema_migrations VALUES (3)")
    with pytest.raises(postgres.OperationalError, match="версия"):
        postgres.open_postgres()


def test_thread_lock_is_released_on_error(tmp_path):
    """Проверяет сериализацию двух сессий одного диалога и независимость остальных."""
    query = "SELECT pg_try_advisory_lock(hashtextextended(current_schema() || ':thread:' || %s, 0))"
    with closing(postgres.open_postgres(tmp_path)) as db:
        with pytest.raises(RuntimeError):
            with lock_postgres_thread(tmp_path, "first"):
                assert not db.execute(query, ("first",)).fetchone()[0]
                assert db.execute(query, ("second",)).fetchone()[0]
                raise RuntimeError
        assert db.execute(query, ("first",)).fetchone()[0]
