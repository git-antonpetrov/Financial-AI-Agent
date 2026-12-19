"""Одноразовые схемы из настоящих миграций только для отдельного тестового PostgreSQL."""

from contextlib import closing, contextmanager
import os
from pathlib import Path
import re
from threading import Lock
from uuid import uuid4

import psycopg2
from psycopg2.extensions import parse_dsn
import pytest

from src.agent_runtime.storage import postgres


def connect(state="runtime"):
    """Открывает независимое подключение к данным теста."""
    return postgres.open_postgres(state)


def dump_bytes(state):
    """Собирает сохранённые значения без расшифровки прикладных данных."""
    with closing(connect(state)) as db:
        chunks = []
        for (table,) in db.execute("SELECT tablename FROM pg_tables WHERE schemaname=current_schema()"):
            for row in db.execute(f'SELECT * FROM "{table}"'):
                chunks.extend(value if isinstance(value, bytes) else str(value).encode() for value in row)
        return b" ".join(chunks)


def _connection():
    dsn = os.getenv("TEST_POSTGRES_DSN", "").strip()
    if (
        not dsn
        or parse_dsn(dsn).get("host") not in {"localhost", "127.0.0.1", "::1"}
        or parse_dsn(dsn).get("dbname") != "postgres"
    ):
        raise RuntimeError("Укажи TEST_POSTGRES_DSN локальной изолированной тестовой БД postgres.")
    raw = psycopg2.connect(dsn, connect_timeout=5)
    raw.autocommit = True
    return raw


@pytest.fixture(autouse=True)
def isolated_runtime(monkeypatch, tmp_path):
    """Переопределяет только фабрику сессий, не меняя прикладной SQL."""
    with _isolated_state(monkeypatch, tmp_path):
        yield


@contextmanager
def isolated_state(tmp_path):
    """Открывает изолированное тестовое состояние для запуска замеров вне pytest."""
    with pytest.MonkeyPatch.context() as patch, _isolated_state(patch, tmp_path):
        yield


def use_worker_state():
    """Подключает процесс, созданный через spawn, к схеме родительского теста."""
    schema = os.environ["TEST_WORKER_SCHEMA"]
    assert re.fullmatch("test_[a-f0-9]{32}", schema)

    def connect_worker(state):
        raw = _connection()
        with raw.cursor() as cur:
            cur.execute(f"SET search_path={schema}")
        return raw

    postgres._connect = connect_worker
    postgres.state_locator = lambda: os.environ["TEST_RUNTIME_STATE"]


@contextmanager
def _isolated_state(monkeypatch, tmp_path):
    states = {}
    guard = Lock()
    monkeypatch.setenv("TEST_RUNTIME_STATE", str(tmp_path / "runtime"))
    monkeypatch.setattr(postgres, "state_locator", lambda: os.getenv("TEST_RUNTIME_STATE") or str(tmp_path / "runtime"))

    def create(state):
        key = str(Path(state).resolve())
        raw = _connection()
        with guard, raw.cursor() as cur:
            if key not in states:
                name = "test_" + uuid4().hex
                ddl = [
                    f"CREATE SCHEMA {name}",
                    f"SET search_path={name}",
                    "CREATE TABLE schema_migrations (version int primary key)",
                ]
                for number, file in enumerate(sorted(Path(postgres.__file__).with_name("migrations").glob("*.sql")), 1):
                    sql = re.sub(
                        r"\b(" + postgres.SCHEMAS.replace(",", "|") + r")\.", name + ".", file.read_text("utf-8")
                    )
                    ddl.extend([sql, f"INSERT INTO schema_migrations VALUES ({number})"])
                cur.execute(";".join(ddl))
                states[key] = name
            else:
                cur.execute(f"SET search_path={states[key]}")
            if key == str(Path(postgres.state_locator()).resolve()):
                monkeypatch.setenv("TEST_WORKER_SCHEMA", states[key])
        return raw

    monkeypatch.setattr(postgres, "_connect", create)
    try:
        yield
    finally:
        if states:
            with closing(_connection()) as raw, raw.cursor() as cur:
                cur.execute("SET lock_timeout='5s'")
                cur.execute("DROP SCHEMA " + ",".join(states.values()) + " CASCADE")
