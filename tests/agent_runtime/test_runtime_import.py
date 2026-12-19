"""Проверяет однократный перенос состояния из прежнего формата с реальной PostgreSQL."""

from contextlib import closing
import hmac
import os
from pathlib import Path
import sqlite3

import pytest

from scripts.maintenance.migrate_runtime_sqlite import MigrationError, migrate, snapshot_digest
from src.agent_runtime.storage.postgres import open_postgres


@pytest.fixture
def legacy(tmp_path: Path) -> tuple[Path, dict[str, Path]]:
    """Создаёт минимальный снимок этапа 4 со старым ключом контракта и произвольными байтами."""
    path = tmp_path / "agent_runtime.db"
    keys = {label: tmp_path / label for label in ("privacy_key", "jobs_key")}
    for f in keys.values():
        f.write_bytes(os.urandom(32))
        f.chmod(0o600)
    privacy = hmac.digest(keys["privacy_key"].read_bytes(), b"agent-runtime-privacy-verify-v1", "sha256").hex()
    index = hmac.digest(keys["jobs_key"].read_bytes(), b"jobs-index-v1", "sha256")
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
            CREATE TABLE privacy_keys (key_id TEXT PRIMARY KEY,kdf_version INTEGER,verifier_hex TEXT,created_at TEXT);
            CREATE TABLE job_keys (id INTEGER PRIMARY KEY,verifier BLOB);
            CREATE TABLE job_threads (thread_id TEXT PRIMARY KEY,owner BLOB,request_id BLOB);
            CREATE TABLE job_tasks (task_id TEXT PRIMARY KEY,thread_id TEXT,owner BLOB,request_id BLOB,
                                    fingerprint BLOB,status TEXT,payload BLOB);
            INSERT INTO job_threads VALUES ('one',x'01',x'03'),('two',x'02',x'04');
            INSERT INTO job_tasks VALUES ('z','one',x'01',x'05',x'09','queued',x'00ff'),
                                         ('a','two',x'02',x'06',x'08','queued',x'ff00');
            CREATE TABLE digital_contracts (
                contract_id TEXT PRIMARY KEY,operation_id TEXT,client_id TEXT,thread_id TEXT,connection_id TEXT,
                contract_hash TEXT,creator_wallet_id TEXT,receiver_wallet_id TEXT,amount TEXT,allow_cancel INTEGER,
                status TEXT,payload TEXT,updated_at TEXT
            );
            INSERT INTO digital_contracts VALUES ('id','operation','alice','one','driver','hash','a','b',
                                                   '1.20',0,'active','PENC1:sample','2026');
            CREATE TABLE invest_trade_reservations (
                order_id TEXT PRIMARY KEY,client_id TEXT,strategy_id TEXT,operation_status TEXT,reserved TEXT,executed TEXT
            );
            INSERT INTO invest_trade_reservations VALUES ('order','alice','s','sending','5.10','0');
            CREATE TABLE invest_paper_orders(order_id TEXT PRIMARY KEY);
            INSERT INTO invest_paper_orders VALUES ('order');
            CREATE TABLE analytics_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,client_id TEXT,source TEXT,connection_id TEXT,captured_at TEXT,
                payload TEXT
            );
            INSERT INTO analytics_snapshots VALUES (97,'alice','bank','primary','2026','PENC1:snapshot');
            DELETE FROM analytics_snapshots;
            CREATE TABLE runtime_nonces(nonce TEXT PRIMARY KEY,expires INTEGER);
            INSERT INTO runtime_nonces VALUES ('used', 2000000000);
        """)
        db.execute("INSERT INTO privacy_keys VALUES ('primary',1,?,'2026')", (privacy,))
        db.execute("INSERT INTO job_keys VALUES (1,?)", (hmac.digest(index, b'["verify"]', "sha256"),))
    return path, keys


def test_import_plain_contract(tmp_path: Path, legacy: tuple[Path, dict[str, Path]]) -> None:
    """Прежний JSON доступен по исходному ключу и сохранён только зашифрованным."""
    from src.agent_runtime.privacy.store import PrivacyKeyring, StateCipher

    path, keys = legacy
    with closing(sqlite3.connect(path)) as src, src:
        src.execute("UPDATE digital_contracts SET payload=?", ('{"receipt":"sample"}',))
        src.executescript("""
            ALTER TABLE privacy_keys ADD COLUMN legacy_compat INTEGER DEFAULT 1;
            CREATE TABLE checkpoints(thread_id TEXT, checkpoint_ns TEXT, checkpoint_id TEXT,
                type TEXT, checkpoint BLOB, metadata_type TEXT, metadata BLOB);
            INSERT INTO checkpoints VALUES ('one','','cid','msgpack',x'810001','json',x'7b7d');
            INSERT INTO analytics_snapshots VALUES (98,'alice','bank','primary','2026','{"old":1}');
        """)
    with closing(open_postgres(tmp_path / "target", for_import=True)) as db:
        migrate(path, db, **keys, apply=True)
        value = db.execute("SELECT payload FROM digital_contracts").fetchone()[0]
        assert value.startswith("PENC1:") and "sample" not in value
        cipher = StateCipher(PrivacyKeyring.from_master_key(keys["privacy_key"].read_bytes()).state_enc_key)
        assert db.execute("SELECT legacy_compat FROM privacy_keys").fetchone()[0] == 0
        snap = db.execute("SELECT payload FROM analytics_snapshots").fetchone()[0]
        assert cipher.decrypt_json(snap, table="analytics_snapshots", row_key="98", client_id="alice") == {"old": 1}
        cp = db.execute("SELECT type, checkpoint, metadata_type, metadata FROM checkpoints").fetchone()
        assert cp[0] == "enc:v1:msgpack" and cp[2] == "enc:v1:json"
        assert (
            cipher.decrypt_bytes(cp[1], table="checkpoints.checkpoint", row_key="one||cid", client_id="one")
            == b"\x81\x00\x01"
        )
        assert cipher.decrypt_bytes(cp[3], table="checkpoints.metadata", row_key="one||cid", client_id="one") == b"{}"
        assert cipher.decrypt_json(value, table="digital_contracts", row_key="id", client_id="alice") == {
            "receipt": "sample"
        }


@pytest.mark.parametrize("flag", [None, 0])
def test_reject_plain_checkpoint(tmp_path: Path, legacy: tuple[Path, dict[str, Path]], flag: int | None) -> None:
    """Отклоняет открытые байты, если исходный рантайм не разрешал чтение старого формата."""
    path, keys = legacy
    with closing(sqlite3.connect(path)) as src, src:
        if flag == 0:
            src.execute("ALTER TABLE privacy_keys ADD COLUMN legacy_compat INTEGER DEFAULT 0")
        src.executescript("""
            CREATE TABLE checkpoint_blobs(thread_id TEXT, checkpoint_ns TEXT, channel TEXT,
                version TEXT, type TEXT, blob BLOB);
            INSERT INTO checkpoint_blobs VALUES ('one','','state','1','json',x'7b7d');
        """)
    with closing(open_postgres(tmp_path / "target", for_import=True)) as db:
        with pytest.raises(MigrationError, match="формат контрольной точки"):
            migrate(path, db, **keys, apply=True)
        assert not db.execute("SELECT 1 FROM privacy_keys").fetchone()


def test_import_roundtrip(tmp_path: Path, legacy: tuple[Path, dict[str, Path]]) -> None:
    """Проверяет откат пробы, порядок очереди, сохранение архивного резерва и идемпотентность."""
    path, keys = legacy
    original = snapshot_digest(path)
    with closing(open_postgres(tmp_path / "target", for_import=True)) as db:
        count = migrate(path, db, **keys)
        assert db.execute("SELECT count(*) FROM job_keys").fetchone()[0] == 0
        assert not db.execute("SELECT is_called FROM job_tasks_queue_seq_seq").fetchone()[0]
        assert migrate(path, db, **keys, apply=True) == count
        assert migrate(path, db, **keys, apply=True) == count
        rows = db.execute("SELECT task_id,payload FROM job_tasks ORDER BY queue_seq").fetchall()
        assert [tuple(row) for row in rows] == [("z", b"\x00\xff"), ("a", b"\xff\x00")]
        assert db.execute("SELECT legacy_placed FROM invest_trade_reservations").fetchone()[0] is True
        assert db.execute("SELECT nonce FROM runtime_nonces").fetchone()[0] == "used"
        assert (
            db.execute("SELECT payload FROM digital_contracts WHERE client_id='alice'").fetchone()[0] == "PENC1:sample"
        )
        assert db.execute("SELECT nextval(pg_get_serial_sequence('analytics_snapshots','id'))").fetchone()[0] == 98
        assert snapshot_digest(path) == original
        with closing(sqlite3.connect(path)) as src, src:
            src.execute("DELETE FROM runtime_nonces")
        with pytest.raises(MigrationError, match="другой снимок"):
            migrate(path, db, **keys, apply=True)


@pytest.mark.parametrize("label", ["privacy_key", "jobs_key"])
def test_reject_wrong_key(tmp_path: Path, legacy: tuple[Path, dict[str, Path]], label: str) -> None:
    """Исключает перенос со случайно заменённым ключом и запись маркера успеха."""
    path, keys = legacy
    keys[label].write_bytes(os.urandom(32))
    with closing(open_postgres(tmp_path / "target", for_import=True)) as db:
        with pytest.raises(MigrationError, match="Ключ"):
            migrate(path, db, **keys, apply=True)
        assert not db.execute("SELECT 1 FROM sqlite_imports").fetchone()


def test_reject_unsafe_snapshot(tmp_path: Path, legacy: tuple[Path, dict[str, Path]]) -> None:
    """Исключает потерю WAL, частичную загрузку и слияние с существующей базой."""
    path, keys = legacy
    with closing(open_postgres(tmp_path / "target", for_import=True)) as db:
        wal = Path(str(path) + "-wal")
        wal.write_bytes(b"pending")
        with pytest.raises(MigrationError, match="журнала"):
            migrate(path, db, **keys, apply=True)
        wal.unlink()
        with closing(sqlite3.connect(path)) as src, src:
            src.execute("ALTER TABLE digital_contracts ADD COLUMN unexpected TEXT")
        with pytest.raises(MigrationError, match="столбцы"):
            migrate(path, db, **keys, apply=True)
        assert not db.execute("SELECT 1 FROM job_keys").fetchone()
        db.execute("INSERT INTO runtime_nonces VALUES ('new', 123)")
        with pytest.raises(MigrationError, match="Слияние"):
            migrate(path, db, **keys, apply=True)
        assert db.execute("SELECT nonce FROM runtime_nonces").fetchone()[0] == "new"
