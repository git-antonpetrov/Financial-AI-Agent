"""Проверяет контракты админ-сервера и обработку отказов индексатора."""

from __future__ import annotations

import asyncio
import hashlib
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from importlib import import_module
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from tests.memory_redis import MemoryRedis


class _AsyncSessionWrapper:
    """Адаптирует синхронную сессию SQLite к асинхронному интерфейсу роутеров и воркеров."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        """Открывает изолированную синхронную сессию."""
        self._session = session_factory()

    async def __aenter__(self) -> "_AsyncSessionWrapper":
        """Возвращает адаптер сессии при входе в контекст."""
        return self

    async def __aexit__(self, exc_type: Any, *_args: Any) -> None:
        """Откатывает незафиксированные изменения и закрывает сессию."""
        if exc_type is not None:
            self._session.rollback()
        self._session.close()

    def add(self, obj: object) -> None:
        """Добавляет ORM-объект в сессию."""
        self._session.add(obj)

    async def delete(self, obj: object) -> None:
        """Удаляет ORM-объект из сессии."""
        self._session.delete(obj)

    async def execute(self, stmt: Any) -> Any:
        """Выполняет запрос SQLAlchemy."""
        return self._session.execute(stmt)

    async def scalar(self, stmt: Any) -> Any:
        """Возвращает скалярное значение запроса."""
        return self._session.scalar(stmt)

    async def get(self, model: type[Any], key: Any, **kwargs: Any) -> Any:
        """Возвращает объект по первичному ключу."""
        return self._session.get(model, key, **kwargs)

    async def flush(self) -> None:
        """Синхронизирует изменения с базой внутри транзакции."""
        self._session.flush()

    async def commit(self) -> None:
        """Фиксирует транзакцию."""
        self._session.commit()

    async def rollback(self) -> None:
        """Откатывает транзакцию."""
        self._session.rollback()

    async def refresh(self, instance: Any) -> None:
        """Обновляет атрибуты ORM-объекта из БД."""
        self._session.refresh(instance)

    @asynccontextmanager
    async def begin_nested(self):
        """Открывает вложенную точку сохранения savepoint."""
        sp = self._session.begin_nested()
        try:
            yield sp
            if sp.is_active:
                sp.commit()
        except Exception:
            if sp.is_active:
                sp.rollback()
            raise


def _sqlite_session_factory(base: Any) -> tuple[Any, sessionmaker[Session]]:
    """Создаёт SQLite ``:memory:`` движок с таблицами переданного ``Base``."""
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


def _issue_self_signed_cert(
    ca_key: rsa.RSAPrivateKey,
    ca_cert: x509.Certificate,
    *,
    cn: str,
    ou: str,
) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    """Выпускает тестовый RSA X.509 сертификат с заданными CN и OU."""
    now = datetime.now(UTC)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=7))
        .sign(ca_key, hashes.SHA256())
    )
    return cert, key


def test_admin_server_ecdsa_receipt_rag_bytes_cert_scope_totp_suspended_and_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Проверяет ECDSA sign_server_receipt, лимит байтов UTF-8 RAG, запрет reader-cert, TOTP и suspended."""
    security = import_module("security")
    crud = import_module("db.crud")
    models = import_module("db.models")
    database = import_module("db.database")
    server = import_module("server")
    rag_search_mod = import_module("routers.rag_search")
    rag_documents_mod = import_module("routers.rag_documents")

    # 1. ECDSA P-256 подпись квитанции и проверка подписи.
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_priv_pem = ec_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode("utf-8")
    ec_pub_pem = ec_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    payload = {"doc_id": 1, "sha256": "abc"}
    sig_b64, fp = security.sign_server_receipt(payload, private_key_pem=ec_priv_pem)
    assert fp == security.calculate_key_fingerprint(ec_pub_pem)
    assert security.verify_digital_signature(ec_pub_pem, sig_b64, b'{"doc_id": 1, "sha256": "abc"}')

    # 2. RAG лимит документа в UTF-8 байтах (PostgreSQL octet_length и SQLite runtime на кириллице).
    pg_sql = str(rag_search_mod._current_documents().compile(dialect=postgresql.dialect()))
    assert "octet_length" in pg_sql
    rag_eng = create_engine("sqlite+pysqlite:///:memory:")
    try:
        database.Base.metadata.create_all(rag_eng)
        max_doc_bytes = rag_search_mod._MAX_DOCUMENT_SIZE
        heavy_cyrillic = "А" * (max_doc_bytes // 2 + 100)  # < 1M символов, но > 1MiB UTF-8 байт.
        assert len(heavy_cyrillic) < max_doc_bytes
        assert len(heavy_cyrillic.encode("utf-8")) > max_doc_bytes
        with rag_eng.begin() as conn:
            conn.execute(
                models.Document.__table__.insert().values(
                    id=1,
                    filename="heavy.md",
                    file_hash=hashlib.sha256(heavy_cyrillic.encode("utf-8")).hexdigest(),
                    system_name="heavy_20261201",
                    short_name="heavy_20261201",
                    agent_name="main",
                    status="completed",
                    raw_content=heavy_cyrillic,
                    created_at=datetime(2026, 12, 1, tzinfo=UTC),
                )
            )
            row = conn.execute(rag_search_mod._current_documents()).mappings().first()
            assert row is not None and row["content"] is None
    finally:
        rag_eng.dispose()

    # 3. rag_client_fingerprint fallback из файла + отказ reader-сертификату и подмене mTLS fingerprint.
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rag-ca")])
    now = datetime.now(UTC)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    security.set_trusted_root_ca(ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8"))
    reader_cert, _ = _issue_self_signed_cert(ca_key, ca_cert, cn="rag-runtime", ou="Financial AI RAG Reader")
    reader_fp = reader_cert.fingerprint(hashes.SHA256()).hex()
    fp_file = tmp_path / "rag_runtime.sha256"
    fp_file.write_text(f"{reader_fp}\n", encoding="utf-8")
    monkeypatch.delenv("RAG_CLIENT_CERT_SHA256", raising=False)
    monkeypatch.setenv("RAG_CLIENT_CERT_SHA256_FILE", str(fp_file))
    assert security.rag_client_fingerprint() == reader_fp

    reader_b64 = reader_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    with pytest.raises(HTTPException) as exc_reader:
        rag_documents_mod._authorize_rag_write_certificate(
            raw_cert=reader_b64,
            x_enclave_cert=None,
            cert_identity={"verified": True, "fingerprint": reader_fp, "serial": str(reader_cert.serial_number)},
            redis_client=MemoryRedis(),
            action_label="upload",
        )
    assert exc_reader.value.status_code == 403

    admin_cert, _ = _issue_self_signed_cert(ca_key, ca_cert, cn="admin-server", ou="Security Operations")
    admin_pem = admin_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    with pytest.raises(HTTPException) as exc_fp_mismatch:
        rag_documents_mod._authorize_rag_write_certificate(
            raw_cert=admin_pem,
            x_enclave_cert=None,
            cert_identity={"verified": True, "fingerprint": "0" * 64, "serial": str(admin_cert.serial_number)},
            redis_client=MemoryRedis(),
            action_label="upload",
        )
    assert exc_fp_mismatch.value.status_code == 403

    # 4. check_totp_enrolled для не-admin и сохранение suspended статуса при регистрации/ротации.
    adm_eng, adm_factory = _sqlite_session_factory(database.Base)
    try:
        monkeypatch.setattr(server, "redis_client", None)

        async def _check_crud_and_totp() -> None:
            """Проверяет 2FA статус не-admin пользователя и сохранение suspended агента."""
            async with _AsyncSessionWrapper(adm_factory) as db:
                await crud.set_system_setting(
                    db,
                    key="AUDITOR_TOTP_SECRET",
                    value="JBSWY3DPEHPK3PXP",
                    description="Test auditor 2FA",
                )
                assert await server.check_totp_enrolled(db, username="auditor") is True
                assert await server.check_totp_enrolled(db, username="operator") is False

                k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
                ).decode("utf-8")
                k2 = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
                ).decode("utf-8")
                k3 = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
                ).decode("utf-8")
                agent = await crud.register_agent(db, "agent-susp", k1)
                agent.status = "suspended"
                await db.commit()
                agent_after_reg = await crud.register_agent(db, "agent-susp", k2)
                assert agent_after_reg.status == "suspended"
                agent_after_rot, _ = await crud.rotate_agent_key(db, "agent-susp", k3)
                assert agent_after_rot.status == "suspended"

        asyncio.run(_check_crud_and_totp())
    finally:
        adm_eng.dispose()

    # 5. vector_worker блокирует плейсхолдеры и plaintext Chroma при STRICT_SECURITY=true.
    from src.admin_server.vectors import vector_worker

    monkeypatch.setenv("STRICT_SECURITY", "true")
    monkeypatch.setenv("CHROMA_ENVELOPE_ENCRYPTION_ENABLED", "false")
    with pytest.raises(RuntimeError, match="STRICT_SECURITY"):
        vector_worker._validate_worker_security()
    monkeypatch.setattr(vector_worker, "reject_known_placeholder_secrets", lambda: None)
    with pytest.raises(RuntimeError, match="CHROMA_ENVELOPE_ENCRYPTION_ENABLED"):
        vector_worker._validate_worker_security()


def test_vector_worker_handles_idle_queue_and_redis_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет запас времени ответа и атомарный опрос очереди через API redis-py."""
    from unittest.mock import Mock, create_autospec

    from redis import Redis
    from redis.exceptions import ResponseError, TimeoutError as RedisTimeoutError

    from src.admin_server.vectors import vector_worker

    monkeypatch.setenv("REDIS_CONNECT_TIMEOUT", "0.3")
    redis_client = create_autospec(Redis, instance=True)
    open_redis = Mock(return_value=redis_client)
    monkeypatch.setattr(vector_worker, "REDIS_PASSWORD", "test-vector-only")
    monkeypatch.setattr(vector_worker, "open_redis_or_none", open_redis)
    monkeypatch.setattr(vector_worker, "redis_client", vector_worker._open_queue_client())
    assert open_redis.call_args.kwargs["username"] == "vector_app"
    assert open_redis.call_args.kwargs["password"] == "test-vector-only"

    redis_client.blmove.return_value = None
    assert vector_worker.fetch_task_reliable() is None
    redis_client.blmove.assert_called_once_with(
        vector_worker.QUEUE_NAME,
        vector_worker.PROCESSING_QUEUE_NAME,
        timeout=5,
        src="RIGHT",
        dest="LEFT",
    )
    assert open_redis.call_args.kwargs["socket_connect_timeout"] == 0.3
    assert open_redis.call_args.kwargs["socket_timeout"] > redis_client.blmove.call_args.kwargs["timeout"]
    assert open_redis.call_args.kwargs["retry_on_timeout"] is False

    redis_client.blmove.side_effect = RedisTimeoutError("Timeout reading from socket")
    with pytest.raises(RedisTimeoutError):
        vector_worker.fetch_task_reliable()
    redis_client.brpoplpush.assert_not_called()

    redis_client.blmove.side_effect = ResponseError("unknown command 'BLMOVE', with args beginning with:")
    redis_client.brpoplpush.return_value = "task"
    assert vector_worker.fetch_task_reliable() == "task"
    redis_client.brpoplpush.assert_called_once_with(
        vector_worker.QUEUE_NAME,
        vector_worker.PROCESSING_QUEUE_NAME,
        timeout=5,
    )


def test_admin_llm_endpoints_and_vector_worker_sanitize_secrets_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Скрывает секреты шлюза и Bearer-токены в ответах admin API и статусах vector_worker."""
    import sys

    sys.path.insert(0, str(Path("src/admin_server").resolve()))
    sys.path.insert(0, str(Path("src/admin_server/fastapi").resolve()))
    server = import_module("server")
    schemas = server.schemas
    from src.admin_server.vectors import vector_worker

    secret_token = "ya29.leak-test-bearer-xyz"
    gw_secret = "gw-leak-secret-123"
    monkeypatch.setenv("GATEWAY_SECRET", gw_secret)

    async def _boom(*args, **kwargs):
        raise RuntimeError(f"upstream failed with Authorization: Bearer {secret_token} X-Gateway-Secret={gw_secret}")

    monkeypatch.setattr(server.default_llm_client, "acompletion", _boom)

    with pytest.raises(HTTPException) as exc_analyze:
        asyncio.run(server.llm_analyze(schemas.LLMAnalyzeRequest(text="Текст"), current_admin=None))
    assert exc_analyze.value.status_code == 500
    assert exc_analyze.value.detail == "LLM Error"
    assert secret_token not in str(exc_analyze.value.detail)
    assert gw_secret not in str(exc_analyze.value.detail)

    with pytest.raises(HTTPException) as exc_repealed:
        asyncio.run(server.llm_find_repealed(schemas.LLMRepealedRequest(snippets=["Текст"]), current_admin=None))
    assert exc_repealed.value.status_code == 500
    assert exc_repealed.value.detail == "LLM Error"

    logged_worker_errors: list[str] = []
    saved_statuses: list[tuple[str | None, str | None, str, str]] = []
    monkeypatch.setattr(vector_worker, "log_error", lambda src, msg: logged_worker_errors.append(f"{src}:{msg}"))
    monkeypatch.setattr(
        vector_worker,
        "update_document_status",
        lambda fh, ag, st, msg: saved_statuses.append((fh, ag, st, msg)),
    )
    mock_minio = MagicMock()
    mock_minio.get_object.return_value = MagicMock(
        read=lambda: b"Valid paragraph content for chunking.",
        close=lambda: None,
        release_conn=lambda: None,
    )
    monkeypatch.setattr(vector_worker, "minio_client", mock_minio)
    mock_collection = MagicMock()
    mock_chroma = MagicMock()
    mock_chroma.get_or_create_collection.return_value = mock_collection
    monkeypatch.setattr(vector_worker, "chroma_client", mock_chroma)
    monkeypatch.setattr(
        vector_worker.default_llm_client,
        "get_embeddings_batch",
        MagicMock(
            side_effect=RuntimeError(
                f"embed error Authorization: Bearer {secret_token} X-Gateway-Secret: {gw_secret}"
            )
        ),
    )

    vector_worker.process_task(
        {
            "action": "upsert",
            "agent": "main",
            "bucket": "knowledge-main",
            "file_path": "rag/doc.md",
            "file_hash": "a" * 64,
            "system_name": "law_01012026",
            "short_name": "law",
            "filename": "law.md",
            "metadata": {},
        }
    )

    assert saved_statuses and saved_statuses[-1][2] == "error"
    assert secret_token not in saved_statuses[-1][3]
    assert gw_secret not in saved_statuses[-1][3]
    assert all(secret_token not in entry and gw_secret not in entry for entry in logged_worker_errors)
