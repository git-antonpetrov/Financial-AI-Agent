"""Проверяет контракты админ-сервера и обработку отказов индексатора."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from importlib import import_module
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from tests.helpers.memory_redis import MemoryRedis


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


def test_admin_server_ecdsa_receipt_cert_scope_totp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Проверяет подпись ECDSA, запрет записи сертификатом чтения и настройку TOTP."""
    security = import_module("src.admin.servers.app.security")
    crud = import_module("src.admin.servers.app.db.crud")
    import_module("src.admin.servers.shared.db.models")
    database = import_module("src.admin.servers.app.db.database")
    two_factor = import_module("src.admin.servers.app.routers.two_factor")
    document_upload_mod = import_module("src.admin.servers.app.routers.document_upload")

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

    # 2. rag_client_fingerprint fallback из файла + отказ reader-сертификату и подмене mTLS fingerprint.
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
    monkeypatch.setattr("src.admin.servers.shared.security.x509._trusted_root_ca_cache", ca_cert)
    reader_cert, _ = _issue_self_signed_cert(ca_key, ca_cert, cn="rag-runtime", ou="Financial AI RAG Reader")
    reader_fp = reader_cert.fingerprint(hashes.SHA256()).hex()
    fp_file = tmp_path / "rag_runtime.sha256"
    fp_file.write_text(f"{reader_fp}\n", encoding="utf-8")
    monkeypatch.delenv("RAG_CLIENT_CERT_SHA256", raising=False)
    monkeypatch.setenv("RAG_CLIENT_CERT_SHA256_FILE", str(fp_file))
    assert security.rag_client_fingerprint() == reader_fp

    reader_b64 = reader_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    with pytest.raises(HTTPException) as exc_reader:
        document_upload_mod._authorize_rag_write_certificate(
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
        document_upload_mod._authorize_rag_write_certificate(
            raw_cert=admin_pem,
            x_enclave_cert=None,
            cert_identity={"verified": True, "fingerprint": "0" * 64, "serial": str(admin_cert.serial_number)},
            redis_client=MemoryRedis(),
            action_label="upload",
        )
    assert exc_fp_mismatch.value.status_code == 403

    # 3. Проверяет настройку TOTP для разных пользователей.
    adm_eng, adm_factory = _sqlite_session_factory(database.Base)
    try:

        async def _check_crud_and_totp() -> None:
            """Проверяет статус 2FA аудитора и оператора."""
            async with _AsyncSessionWrapper(adm_factory) as db:
                await crud.set_system_setting(
                    db,
                    key="AUDITOR_TOTP_SECRET",
                    value="JBSWY3DPEHPK3PXP",
                    description="Test auditor 2FA",
                )
                assert await two_factor.check_totp_enrolled(db, username="auditor") is True
                assert await two_factor.check_totp_enrolled(db, username="operator") is False

        asyncio.run(_check_crud_and_totp())
    finally:
        adm_eng.dispose()
