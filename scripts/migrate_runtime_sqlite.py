"""Однократно переносит остановленный рантайм этапа 4 в пустую PostgreSQL без расшифровки данных."""

from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
from typing import Any

import psycopg2

from src.agent_runtime.privacy.store import PrivacyKeyring, StateCipher

# Имена SQL-объектов берутся только из этого перечня и каталога PostgreSQL.
_TABLES = (
    "privacy_keys",
    "privacy_sequence",
    "privacy_mappings",
    "privacy_draft_bindings",
    "privacy_refs",
    "job_keys",
    "job_threads",
    "job_tasks",
    "runtime_nonces",
    "thread_owners",
    "checkpoints",
    "checkpoint_blobs",
    "checkpoint_writes",
    "connector_versions",
    "runtime_connector_operations",
    "connector_sends",
    "bank_operations",
    "bank_sent_nonces",
    "invest_operations",
    "invest_strategy_versions",
    "invest_trade_reservations",
    "digital_operations",
    "digital_contracts",
    "digital_dialog_context",
    "analytics_snapshots",
    "analytics_dialog_state",
)
_COUNTERS = {"bank_operations": "seq", "analytics_snapshots": "id"}


class MigrationError(Exception):
    """Описывает отказ без вывода содержимого записей и учётных данных."""


def snapshot_digest(path: Path) -> str:
    """Отказывает при незавершённом журнале или подмене файла источника."""
    if not stat.S_ISREG(path.lstat().st_mode):
        raise MigrationError("Нужен обычный файл исходной базы.")
    for suffix in ("-wal", "-journal"):
        journal = Path(str(path) + suffix)
        if journal.is_symlink() or (journal.exists() and journal.stat().st_size):
            raise MigrationError("Останови прежнюю версию и заверши запись журнала SQLite до переноса.")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _key(path: Path) -> bytes:
    """Читает существующий ключ без создания замены и без перехода по симлинку."""
    if not stat.S_ISREG(path.lstat().st_mode):
        raise MigrationError("Нужен обычный файл ключа.")
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)), "rb") as f:
        info = os.fstat(f.fileno())
        if os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.geteuid()):
            raise MigrationError("Проверь владельца и права на исходный ключ.")
        key = f.read(33)
        if len(key) != 32:
            raise MigrationError("Исходный ключ повреждён.")
        return key


def _verify_source(src: sqlite3.Connection, privacy_key: Path, jobs_key: Path) -> set[str]:
    """Сверяет целостность снимка, состав таблиц и оба контрольных значения ключей."""
    src.execute("PRAGMA trusted_schema=OFF")
    src.execute("PRAGMA query_only=ON")
    if src.execute("PRAGMA integrity_check").fetchone() != ("ok",):
        raise MigrationError("Нарушена целостность SQLite.")
    tables = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if tables.difference(_TABLES, {"sqlite_sequence", "sqlite_stat1", "sqlite_stat4", "invest_paper_orders"}):
        raise MigrationError("Исходная БД содержит неизвестные таблицы. Проверь версию источника.")
    if "privacy_keys" not in tables:
        raise MigrationError("Требуется исходная база с ключами privacy этапа 4.")
    keys = src.execute("SELECT key_id, kdf_version, verifier_hex FROM privacy_keys").fetchall()
    expected = hmac.digest(_key(privacy_key), b"agent-runtime-privacy-verify-v1", "sha256").hex()
    if len(keys) != 1 or keys[0][:2] != ("primary", 1) or not hmac.compare_digest(keys[0][2], expected):
        raise MigrationError("Ключ privacy не соответствует снимку.")
    if tables.intersection({"job_keys", "job_tasks", "job_threads"}):
        verifier = src.execute("SELECT id, verifier FROM job_keys").fetchall()
        index_key = hmac.digest(_key(jobs_key), b"jobs-index-v1", "sha256")
        mac = hmac.digest(index_key, b'["verify"]', "sha256")
        if len(verifier) != 1 or verifier[0][0] != 1 or not hmac.compare_digest(verifier[0][1], mac):
            raise MigrationError("Ключ очереди не соответствует снимку.")
    return tables


_PAYLOAD_KEYS = {
    "digital_contracts": "contract_id",
    "digital_operations": "operation_id",
    "digital_dialog_context": "thread_id",
    "invest_operations": "operation_id",
    "invest_strategy_versions": "strategy_id",
    "analytics_dialog_state": "thread_id",
    "analytics_snapshots": "id",
    "bank_operations": "operation_id",
}


def _protect(table: str, record: dict[str, Any], cipher: StateCipher, legacy: bool) -> None:
    """Оборачивает старые данные тем же AEAD и AAD, что использует рабочий читатель."""
    if table == "privacy_keys" and "legacy_compat" in record:
        record["legacy_compat"] = 0
    if table in _PAYLOAD_KEYS:
        key = str(record[_PAYLOAD_KEYS[table]])
        if table == "invest_strategy_versions":
            key += ":" + str(record["version"])
        bank = table == "bank_operations"
        fields = (
            ("execution_params_json", "display_json", "confirmation_json", "result_payload_json")
            if bank
            else ("payload",)
        )
        for field in fields:
            value = record.get(field)
            if value is None or value.startswith("PENC1:"):
                continue
            contract = table == "digital_contracts"
            if not legacy and not contract:
                raise MigrationError("Открытый JSON запрещён для этой версии снимка.")
            if not isinstance(json.loads(value), dict if contract else (dict, list)):
                raise MigrationError("Неверный формат открытого JSON.")
            record[field] = cipher.encrypt_text(
                value, table=f"{table}.{field}" if bank else table, row_key=key, client_id=record["client_id"]
            )
    if table not in {"checkpoints", "checkpoint_blobs", "checkpoint_writes"}:
        return
    thread = record["thread_id"]
    parts = [thread, record["checkpoint_ns"]]
    if table == "checkpoint_blobs":
        if record["type"] == "empty" and not record["blob"]:
            return
        parts.extend([record["channel"], record["version"]])
    else:
        parts.append(record["checkpoint_id"])
        if table == "checkpoint_writes":
            parts.extend([record["task_id"], str(record["idx"])])
    fields = ("checkpoint", "metadata") if table == "checkpoints" else ("blob",)
    for field in fields:
        tag = "metadata_type" if field == "metadata" else "type"
        kind = record[tag]
        if kind.startswith("enc:v1:") and "pickle" not in kind.lower() and record[field].startswith(b"PENC1\x00"):
            continue
        if not legacy or kind not in ("json", "msgpack"):
            raise MigrationError("Недопустимый формат контрольной точки.")
        suffix = "value" if table == "checkpoint_writes" else field
        record[field] = cipher.encrypt_bytes(
            record[field], table=f"{table}.{suffix}", row_key="|".join(parts), client_id=thread
        )
        record[tag] = "enc:v1:" + kind


def _copy_table(
    src: sqlite3.Connection, dest: Any, table: str, tables: set[str], cipher: StateCipher, apply: bool, legacy: bool
) -> int:
    """Переносит строки в порядке rowid, сохраняя идентификаторы и шифротексты."""
    target = dest.execute(
        "SELECT attname FROM pg_catalog.pg_attribute WHERE attrelid=to_regclass(%s) "
        "AND attnum>0 AND NOT attisdropped ORDER BY attnum",
        (table,),
    ).fetchall()
    available = {r[1] for r in src.execute(f'PRAGMA table_info("{table}")')}
    columns = [r[0] for r in target if r[0] in available]
    if not columns or set(columns) != available:
        raise MigrationError(f"Несовместимые столбцы таблицы {table}.")
    fields = ", ".join(f'"{c}"' for c in columns)
    select = fields
    if table == "invest_trade_reservations" and "invest_paper_orders" in tables:
        fields += ", legacy_placed"
        select += ", EXISTS(SELECT 1 FROM invest_paper_orders p WHERE p.order_id=s.order_id)"
    placed = select != fields
    identity = {"job_tasks": "queue_seq", "digital_contracts": "seq", "invest_trade_reservations": "seq"}.get(table)
    if identity and not apply:
        fields += ", " + identity
    rows = src.execute(f'SELECT {select} FROM "{table}" s ORDER BY s.rowid')
    count = 0
    for row in rows:
        if placed:
            row = (*row[:-1], bool(row[-1]))
        else:
            record = dict(zip(columns, row, strict=True))
            _protect(table, record, cipher, legacy)
            row = tuple(record.values())
        if identity and not apply:
            row = (*row, count + 1)
        params = ", ".join(["%s"] * len(row))
        dest.execute(f'INSERT INTO "{table}" ({fields}) VALUES ({params})', row)
        count += 1
    if dest.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0] != count:
        raise MigrationError(f"Не совпало число записей в {table}.")
    return count


def migrate(
    path: Path,
    dest: Any,
    *,
    privacy_key: Path,
    jobs_key: Path,
    apply: bool = False,
) -> int:
    """Проверяет перенос одной транзакцией. Записывает изменения только при явном подтверждении."""
    digest = snapshot_digest(path)
    with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro&immutable=1", uri=True)) as src:
        tables = _verify_source(src, privacy_key, jobs_key)
        has_flag = any(col[1] == "legacy_compat" for col in src.execute("PRAGMA table_info(privacy_keys)"))
        legacy = has_flag and src.execute("SELECT legacy_compat FROM privacy_keys").fetchone() == (1,)
        dest.execute("BEGIN")
        try:
            dest.execute("SET LOCAL lock_timeout='10s'")
            dest.execute("SELECT pg_advisory_xact_lock(471205001)")
            previous = dest.execute("SELECT source_digest, rows_copied FROM sqlite_imports").fetchall()
            if previous:
                if len(previous) == 1 and previous[0][0] == digest:
                    return previous[0][1]
                raise MigrationError("В эту базу уже переносили другой снимок.")
            dest.execute("LOCK TABLE " + ", ".join(_TABLES) + " IN SHARE ROW EXCLUSIVE MODE")
            for table in _TABLES:
                if dest.execute(f'SELECT 1 FROM "{table}" LIMIT 1').fetchone():
                    raise MigrationError("Целевая база уже содержит состояние. Слияние запрещено.")
            cipher = StateCipher(PrivacyKeyring.from_master_key(_key(privacy_key)).state_enc_key)
            count = sum(
                _copy_table(src, dest, name, tables, cipher, apply, legacy) for name in _TABLES if name in tables
            )
            if snapshot_digest(path) != digest:
                raise MigrationError("Исходный снимок изменился во время переноса.")
            dest.execute("INSERT INTO sqlite_imports (source_digest,rows_copied) VALUES (%s,%s)", (digest, count))
            if apply:
                for table, column in _COUNTERS.items():
                    high = dest.execute(f'SELECT max("{column}") FROM "{table}"').fetchone()[0]
                    if "sqlite_sequence" in tables:
                        counter = src.execute("SELECT seq FROM sqlite_sequence WHERE name=?", (table,)).fetchone()
                        if counter:
                            high = max(high or 0, counter[0])
                    if high:
                        dest.execute("SELECT setval(pg_get_serial_sequence(%s,%s),%s,true)", (table, column, high))
                dest.commit()
            return count
        finally:
            dest.rollback()


def main() -> None:
    """Запускает операторский импорт в окружении сервиса. Печатает только итог проверки."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Зафиксировать перенос после проверки.")
    args = parser.parse_args()
    from src.agent_runtime.shared.postgres import open_postgres

    try:
        with closing(open_postgres("runtime", for_import=True)) as dest:
            count = migrate(
                Path(os.environ["AGENT_RUNTIME_LEGACY_STATE"]),
                dest,
                privacy_key=Path(os.environ["AGENT_RUNTIME_PRIVACY_KEY_FILE"]),
                jobs_key=Path(os.environ["AGENT_RUNTIME_JOBS_KEY_FILE"]),
                apply=args.apply,
            )
    except MigrationError as exc:
        parser.error(str(exc))
    except (KeyError, ValueError, TypeError, OSError, sqlite3.Error, psycopg2.Error, RuntimeError):
        parser.error("Перенос не подтверждён. Проверь доступ, версию схемы, ключи и журнал источника.")
    print("Перенос подтверждён." if args.apply else "Проверка пройдена без фиксации.", "Записей:", count)


if __name__ == "__main__":
    main()
