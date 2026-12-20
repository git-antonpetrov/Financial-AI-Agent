"""
Тесты для Фазы 3: Защита Сервера Администратора (Zero-Trust mTLS, CRL, Nonce Replay Protection,
проверка цифровой подписи X-Signature и эндпоинт приема документов в RAG POST /api/v1/rag/documents).
"""

import os
import sys
import json
import time
import uuid
import base64
from unittest.mock import MagicMock
import pytest

from fastapi import HTTPException
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography import x509
from cryptography.x509.oid import NameOID
import datetime

# Моки внешних сервисов (только отсутствующих в окружении)
for mod in ["redis", "psycopg2", "psycopg2.pool"]:
    if mod not in sys.modules:
        try:
            __import__(mod)
        except ImportError:
            sys.modules[mod] = MagicMock()

from src.admin.servers.app import app as server
from src.admin.servers.app.app import app
from src.admin.servers.app.db import models
from src.admin.servers.app.db.database import get_db
from src.admin.servers.app.security import (
    _revoked_certs_memory,
    clear_admin_nonces_cache,
    compute_rag_canonical_digest,
    is_certificate_revoked_in_redis,
    record_admin_nonce_if_new,
    reset_trusted_root_ca,
    revoke_certificate_in_redis,
    set_trusted_root_ca,
    settings,
    sign_server_receipt,
    verify_digital_signature,
    verify_mtls_client_identity,
)

server.minio_client = MagicMock()
server.minio_client.bucket_exists.return_value = True


# --- Хелперы для генерации тестовых ключей и сертификатов ---

@pytest.fixture(scope="module")
def root_ca_fixture():
    """Генерирует тестовый доверенный Root CA для проверки цепочки."""
    ca_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FinancialAI"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Zero-Trust Root CA"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_priv.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=10))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_priv, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    return ca_priv, ca_cert, ca_pem


@pytest.fixture(scope="module")
def client_keypair():
    """Генерирует тестовую пару ключей RSA-2048 для клиента."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode("utf-8")
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    return priv, priv_pem, pub_pem


@pytest.fixture(scope="module")
def client_x509_cert(client_keypair, root_ca_fixture):
    """Генерирует тестовый X.509 сертификат клиента, подписанный Root CA."""
    priv, _, pub_pem = client_keypair
    ca_priv, ca_cert, _ = root_ca_fixture
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FinancialAI"),
        x509.NameAttribute(NameOID.COMMON_NAME, "superadmin-workstation"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(priv.public_key())
        .serial_number(100500)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_priv, hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    return cert, cert_pem, "100500"


@pytest.fixture(autouse=True)
def clean_test_state(root_ca_fixture):
    """Очищает кэши nonces и отзывов перед каждым тестом и регистрирует доверенный Root CA."""
    _, ca_cert, _ = root_ca_fixture
    set_trusted_root_ca(ca_cert)
    clear_admin_nonces_cache()
    _revoked_certs_memory.clear()
    yield
    clear_admin_nonces_cache()
    _revoked_certs_memory.clear()
    reset_trusted_root_ca()


# --- 1. ТЕСТЫ БАЗЫ ОТЗЫВОВ СЕРТИФИКАТОВ (CRL / REVOCATION) ---

def test_certificate_revocation_lifecycle():
    """Проверяет добавление сертификата в черный список и проверку статуса отзыва."""
    serial = "99887766"
    fingerprint = "sha256:aabbccddeeff"

    assert not is_certificate_revoked_in_redis(serial=serial)
    assert not is_certificate_revoked_in_redis(fingerprint=fingerprint)

    # Отзываем по серийному номеру
    revoke_certificate_in_redis(serial=serial)
    assert is_certificate_revoked_in_redis(serial=serial) is True
    assert is_certificate_revoked_in_redis(serial="11111111") is False

    # Отзываем по отпечатку
    revoke_certificate_in_redis(fingerprint=fingerprint)
    assert is_certificate_revoked_in_redis(fingerprint=fingerprint) is True
    assert is_certificate_revoked_in_redis(fingerprint="sha256:00000000") is False


def test_mtls_blocks_revoked_certificate():
    """Проверяет, что отозванный сертификат блокируется валидатором идентичности mTLS."""
    revoked_serial = "88884444"
    revoke_certificate_in_redis(serial=revoked_serial)

    from fastapi import Request
    scope = {
        "type": "http",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_INTERNAL_SECRET"].encode()),
            (b"x-client-cert-verify", b"SUCCESS"),
            (b"x-client-cert-subject", b"CN=superadmin-workstation,O=FinancialAI"),
            (b"x-client-cert-serial", revoked_serial.encode("utf-8")),
        ]
    }
    req = Request(scope)

    with pytest.raises(HTTPException) as exc:
        verify_mtls_client_identity(req)
    assert exc.value.status_code == 401
    assert "отозван" in exc.value.detail or "revoked" in exc.value.detail.lower()


# --- 2. ТЕСТЫ ЗАЩИТЫ ОТ REPLAY-АТАК (NONCE PROTECTION) ---

def test_nonce_store_replay_prevention():
    """Проверяет, что повторное использование Nonce немедленно отклоняется."""
    nonce = f"test-nonce-{uuid.uuid4()}"

    # Первое использование - успешно
    assert record_admin_nonce_if_new(nonce) is True

    # Второе использование того же nonce (Replay Attack) - заблокировано
    assert record_admin_nonce_if_new(nonce) is False

    # Пустой или пробельный nonce - отклоняется
    assert record_admin_nonce_if_new("") is False
    assert record_admin_nonce_if_new("   ") is False

    # Другой nonce - разрешен
    another_nonce = f"test-nonce-{uuid.uuid4()}"
    assert record_admin_nonce_if_new(another_nonce) is True


# --- 3. ТЕСТЫ ЦИФРОВЫХ ПОДПИСЕЙ И КВИТАНЦИЙ СЕРВЕРА ---

def test_verify_digital_signature_rsa_pss(client_keypair):
    """Проверяет корректность подписи и валидации по алгоритму RSA-PSS."""
    priv, _, pub_pem = client_keypair
    payload = b"test payload for zero-trust verification"

    # Подпись RSA-PSS
    sig_raw = priv.sign(
        payload,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )
    sig_b64 = base64.b64encode(sig_raw).decode("ascii")

    # Валидация подписи
    assert verify_digital_signature(pub_pem, sig_b64, payload) is True

    # Модификация полезной нагрузки должна приводить к сбою валидации
    assert verify_digital_signature(pub_pem, sig_b64, b"tampered payload") is False

    # Поврежденная подпись
    assert verify_digital_signature(pub_pem, "invalid_sig_base64", payload) is False


def test_verify_digital_signature_pkcs1v15_and_x509(client_keypair, client_x509_cert):
    """Проверяет валидацию подписи PKCS#1 v1.5 (Windows Hello / TPM) и работу с X.509 сертификатом."""
    priv, _, _ = client_keypair
    _, cert_pem, _ = client_x509_cert
    payload = b"hardware-backed tpm 2.0 biometric sign request"

    # Подпись PKCS#1 v1.5
    sig_raw = priv.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    sig_b64 = base64.b64encode(sig_raw).decode("ascii")

    # Валидация по X.509 PEM сертификату
    assert verify_digital_signature(cert_pem, sig_b64, payload) is True


def test_sign_server_receipt():
    """Проверяет подписание квитанции сервером и соответствие цифровой подписи."""
    receipt_data = {
        "receipt_id": str(uuid.uuid4()),
        "status": "QUEUED_FOR_INDEXING",
        "document_id": "test_hash_123",
        "timestamp": int(time.time()),
        "nonce": "nonce-abc"
    }

    sig_b64, fp = sign_server_receipt(receipt_data)
    assert sig_b64 and len(sig_b64) > 50
    assert fp.startswith("sha256:")

    # Проверяем подпись квитанции публичным ключом сервера
    canonical_receipt = json.dumps(receipt_data, sort_keys=True, ensure_ascii=False).encode("utf-8")
    assert verify_digital_signature(settings.PUBLIC_KEY, sig_b64, canonical_receipt) is True


# --- 4. ИНТЕГРАЦИОННЫЕ ТЕСТЫ ЭНДПОИНТА POST /api/v1/rag/documents ---

class MockDbSession:
    """Имитатор AsyncSession для моделей Document и AuditLog в памяти."""
    def __init__(self):
        self.documents = []
        self.logs = []

    def get_bind(self):
        return None

    def add(self, entry):
        if isinstance(entry, models.AuditLog):
            if not getattr(entry, "id", None):
                entry.id = len(self.logs) + 1
            self.logs.append(entry)
        else:
            if not getattr(entry, "id", None):
                entry.id = len(self.documents) + 1
            self.documents.append(entry)

    async def commit(self):
        pass

    async def refresh(self, entry):
        pass

    async def execute(self, statement):
        class ScalarResult:
            def __init__(self, items):
                self._items = items
            def scalars(self):
                return self
            def all(self):
                return list(self._items)
            def first(self):
                return self._items[0] if self._items else None
            def scalar_one_or_none(self):
                return self._items[0] if self._items else None

        return ScalarResult(list(self.logs))


@pytest.fixture
def mock_db_session(monkeypatch):
    """Создает сессию базы данных в памяти и изолирует MinIO для тестов."""
    try:
        from src.admin.servers.app.routers import rag_documents as rag_docs
        mock_minio = MagicMock()
        mock_minio.bucket_exists.return_value = True
        from tests.helpers.memory_redis import MemoryRedis

        queue = MemoryRedis()
        monkeypatch.setattr(rag_docs, "_get_external_services", lambda: (mock_minio, queue))
    except Exception:
        pass
    return MockDbSession()


def test_submit_rag_document_success(client_keypair, client_x509_cert, mock_db_session):
    """
    Проверяет успешный сквозной сценарий добавления документа в RAG:
    - Клиент подписывает запрос аппаратным ключом;
    - Сервер валидирует подпись, Nonce, Timestamp;
    - Возвращает статус 201 Created и подписанный AckReceipt.
    """
    priv, _, _ = client_keypair
    _, cert_pem, _ = client_x509_cert

    app.dependency_overrides[get_db] = lambda: mock_db_session

    try:
        client = TestClient(app)

        body_dict = {
            "document_title": "Анализ ликвидности банка Q3 2026",
            "collection_name": "knowledge-main",
            "content": "# Отчет\nНорматив краткосрочной ликвидности Н26 соблюден в объеме 145%.",
            "metadata": {"source": "admin_workstation", "classification": "restricted", "reason": "Новая редакция"}
        }
        body_bytes = json.dumps(body_dict, ensure_ascii=False).encode("utf-8")

        now_ts = int(time.time())
        nonce = f"nonce-{uuid.uuid4()}"

        canonical_bytes = compute_rag_canonical_digest(
            timestamp=now_ts,
            nonce=nonce,
            body_bytes=body_bytes
        )

        # Подпись RSA-PSS
        sig_raw = priv.sign(
            canonical_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        sig_b64 = base64.b64encode(sig_raw).decode("ascii")

        headers = {
            "Content-Type": "application/json",
            "X-Signature": sig_b64,
            "X-Nonce": nonce,
            "X-Timestamp": str(now_ts),
            "X-Cert": cert_pem,
            "X-Proxy-Secret": os.environ["PROXY_INTERNAL_SECRET"],
        "X-Client-Cert-Verify": "SUCCESS",
            "X-Client-Cert-Subject": "CN=superadmin-workstation,O=FinancialAI",
            "X-Client-Cert-Serial": "100500",
        }

        resp = client.post("/api/v1/rag/documents", content=body_bytes, headers=headers)
        assert resp.status_code == 201
        data = resp.json()

        assert data["status"] == "QUEUED_FOR_INDEXING"
        assert data["document_title"] == "Анализ ликвидности банка Q3 2026"
        assert data["collection_name"] == "knowledge-main"
        assert data["nonce"] == nonce
        assert data["signature"] is not None
        assert data["server_key_fingerprint"].startswith("sha256:")

        # Проверка заголовков ответа
        assert resp.headers.get("X-Server-Signature") == data["signature"]
        # Проверка сохранения документа в БД
        assert len(mock_db_session.documents) > 0
        saved_doc = mock_db_session.documents[0]
        assert saved_doc.system_name == "Анализ ликвидности банка Q3 2026"
        assert saved_doc.agent_name == "main"
        assert saved_doc.raw_content is not None
        assert json.loads(mock_db_session.logs[-1].details)["reason"] == "Новая редакция"

    finally:
        app.dependency_overrides.pop(get_db, None)


def test_submit_rag_document_replay_attack_rejected(client_keypair, client_x509_cert, mock_db_session):
    """Проверяет отклонение повторного запроса с тем же Nonce (код 409 Conflict)."""
    priv, _, _ = client_keypair
    _, cert_pem, _ = client_x509_cert

    app.dependency_overrides[get_db] = lambda: mock_db_session

    try:
        client = TestClient(app)

        body_dict = {"document_title": "Doc1", "content": "Content"}
        body_bytes = json.dumps(body_dict).encode("utf-8")
        now_ts = int(time.time())
        nonce = f"replay-test-nonce-{uuid.uuid4()}"

        canonical = compute_rag_canonical_digest(now_ts, nonce, body_bytes)
        sig_raw = priv.sign(
            canonical,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        sig_b64 = base64.b64encode(sig_raw).decode("ascii")

        headers = {
            "Content-Type": "application/json",
            "X-Signature": sig_b64,
            "X-Nonce": nonce,
            "X-Timestamp": str(now_ts),
            "X-Cert": cert_pem,
        }

        # 1-й запрос успешен
        resp1 = client.post("/api/v1/rag/documents", content=body_bytes, headers=headers)
        assert resp1.status_code == 201

        # 2-й запрос с тем же Nonce отклоняется с 409 Conflict
        resp2 = client.post("/api/v1/rag/documents", content=body_bytes, headers=headers)
        assert resp2.status_code == 409
        assert "Replay attack" in resp2.json()["detail"]

    finally:
        app.dependency_overrides.pop(get_db, None)


def test_submit_rag_document_expired_timestamp_rejected(client_keypair, client_x509_cert, mock_db_session):
    """Проверяет отклонение запроса с устаревшей временной меткой (>300с, код 400 Bad Request)."""
    priv, _, _ = client_keypair
    _, cert_pem, _ = client_x509_cert

    app.dependency_overrides[get_db] = lambda: mock_db_session

    try:
        client = TestClient(app)

        body_dict = {"document_title": "Stale Doc", "content": "Stale Content"}
        body_bytes = json.dumps(body_dict).encode("utf-8")
        stale_ts = int(time.time()) - 500  # 500 секунд назад
        nonce = f"stale-nonce-{uuid.uuid4()}"

        canonical = compute_rag_canonical_digest(stale_ts, nonce, body_bytes)
        sig_raw = priv.sign(
            canonical,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        sig_b64 = base64.b64encode(sig_raw).decode("ascii")

        headers = {
            "Content-Type": "application/json",
            "X-Signature": sig_b64,
            "X-Nonce": nonce,
            "X-Timestamp": str(stale_ts),
            "X-Cert": cert_pem,
        }

        resp = client.post("/api/v1/rag/documents", content=body_bytes, headers=headers)
        assert resp.status_code == 400
        assert "истек" in resp.json()["detail"] or "expired" in resp.json()["detail"].lower()

    finally:
        app.dependency_overrides.pop(get_db, None)


def test_submit_rag_document_invalid_signature_rejected(client_keypair, client_x509_cert, mock_db_session):
    """Проверяет отклонение запроса с поддельной цифровой подписью (код 401 Unauthorized)."""
    _, _, _ = client_keypair
    _, cert_pem, _ = client_x509_cert

    # Генерируем ключ злоумышленника
    fake_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    app.dependency_overrides[get_db] = lambda: mock_db_session

    try:
        client = TestClient(app)

        body_dict = {"document_title": "Fake Doc", "content": "Malicious Content"}
        body_bytes = json.dumps(body_dict).encode("utf-8")
        now_ts = int(time.time())
        nonce = f"fake-sig-nonce-{uuid.uuid4()}"

        canonical = compute_rag_canonical_digest(now_ts, nonce, body_bytes)
        # Подписываем ключом злоумышленника, а в X-Cert передаем сертификат администратора
        sig_raw = fake_priv.sign(
            canonical,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        sig_b64 = base64.b64encode(sig_raw).decode("ascii")

        headers = {
            "Content-Type": "application/json",
            "X-Signature": sig_b64,
            "X-Nonce": nonce,
            "X-Timestamp": str(now_ts),
            "X-Cert": cert_pem,
        }

        resp = client.post("/api/v1/rag/documents", content=body_bytes, headers=headers)
        assert resp.status_code == 401
        assert "подпись" in resp.json()["detail"].lower() or "signature" in resp.json()["detail"].lower()

    finally:
        app.dependency_overrides.pop(get_db, None)


def test_submit_rag_document_self_signed_cert_rejected(client_keypair, mock_db_session):
    """Проверяет жесткое отклонение самоподписанного сертификата (HTTP 401)."""
    priv, _, _ = client_keypair
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "rogue-self-signed")
    ])
    self_signed = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(priv.public_key())
        .serial_number(999999)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(priv, hashes.SHA256())
    )
    cert_pem = self_signed.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    app.dependency_overrides[get_db] = lambda: mock_db_session
    try:
        client = TestClient(app)
        body_bytes = json.dumps({"document_title": "Test", "content": "Text"}).encode("utf-8")
        now_ts = int(time.time())
        nonce = f"nonce-{uuid.uuid4()}"
        canonical = compute_rag_canonical_digest(now_ts, nonce, body_bytes)
        sig = priv.sign(canonical, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        headers = {
            "Content-Type": "application/json",
            "X-Signature": base64.b64encode(sig).decode("ascii"),
            "X-Nonce": nonce,
            "X-Timestamp": str(now_ts),
            "X-Cert": cert_pem,
        }
        resp = client.post("/api/v1/rag/documents", content=body_bytes, headers=headers)
        assert resp.status_code == 401
        assert "самоподписан" in resp.json()["detail"].lower()
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_submit_rag_document_untrusted_ca_rejected(client_keypair, mock_db_session):
    """Проверяет отклонение сертификата, выданного недоверенным Root CA (HTTP 401)."""
    priv, _, _ = client_keypair
    rogue_priv = rsa.generate_private_key(65537, 2048)
    rogue_ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Rogue Untrusted CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "attacker")]))
        .issuer_name(rogue_ca_name)
        .public_key(priv.public_key())
        .serial_number(888888)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(rogue_priv, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    app.dependency_overrides[get_db] = lambda: mock_db_session
    try:
        client = TestClient(app)
        body_bytes = json.dumps({"document_title": "Test", "content": "Text"}).encode("utf-8")
        now_ts = int(time.time())
        nonce = f"nonce-{uuid.uuid4()}"
        canonical = compute_rag_canonical_digest(now_ts, nonce, body_bytes)
        sig = priv.sign(canonical, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        headers = {
            "Content-Type": "application/json",
            "X-Signature": base64.b64encode(sig).decode("ascii"),
            "X-Nonce": nonce,
            "X-Timestamp": str(now_ts),
            "X-Cert": cert_pem,
        }
        resp = client.post("/api/v1/rag/documents", content=body_bytes, headers=headers)
        assert resp.status_code == 401
        assert "не совпадает с доверенным root ca" in resp.json()["detail"].lower() or "root ca" in resp.json()["detail"].lower()
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_submit_rag_document_expired_cert_rejected(client_keypair, root_ca_fixture, mock_db_session):
    """Проверяет отклонение просроченного клиентского сертификата (HTTP 401)."""
    priv, _, _ = client_keypair
    ca_priv, ca_cert, _ = root_ca_fixture
    now = datetime.datetime.now(datetime.timezone.utc)
    expired_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "expired-operator")]))
        .issuer_name(ca_cert.subject)
        .public_key(priv.public_key())
        .serial_number(777777)
        .not_valid_before(now - datetime.timedelta(days=10))
        .not_valid_after(now - datetime.timedelta(days=1))
        .sign(ca_priv, hashes.SHA256())
    )
    cert_pem = expired_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    app.dependency_overrides[get_db] = lambda: mock_db_session
    try:
        client = TestClient(app)
        body_bytes = json.dumps({"document_title": "Test", "content": "Text"}).encode("utf-8")
        now_ts = int(time.time())
        nonce = f"nonce-{uuid.uuid4()}"
        canonical = compute_rag_canonical_digest(now_ts, nonce, body_bytes)
        sig = priv.sign(canonical, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        headers = {
            "Content-Type": "application/json",
            "X-Signature": base64.b64encode(sig).decode("ascii"),
            "X-Nonce": nonce,
            "X-Timestamp": str(now_ts),
            "X-Cert": cert_pem,
        }
        resp = client.post("/api/v1/rag/documents", content=body_bytes, headers=headers)
        assert resp.status_code == 401
        assert "истек" in resp.json()["detail"].lower()
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_submit_rag_document_revoked_serial_rejected(client_keypair, client_x509_cert, mock_db_session):
    """Проверяет мгновенную блокировку запроса при отзыве серийного номера сертификата в Redis CRL (HTTP 401)."""
    priv, _, _ = client_keypair
    _, cert_pem, serial = client_x509_cert

    # Отзываем сертификат в Redis
    revoke_certificate_in_redis(serial=serial, reason="key_compromised")

    app.dependency_overrides[get_db] = lambda: mock_db_session
    try:
        client = TestClient(app)
        body_bytes = json.dumps({"document_title": "Test", "content": "Text"}).encode("utf-8")
        now_ts = int(time.time())
        nonce = f"nonce-{uuid.uuid4()}"
        canonical = compute_rag_canonical_digest(now_ts, nonce, body_bytes)
        sig = priv.sign(canonical, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        headers = {
            "Content-Type": "application/json",
            "X-Signature": base64.b64encode(sig).decode("ascii"),
            "X-Nonce": nonce,
            "X-Timestamp": str(now_ts),
            "X-Cert": cert_pem,
        }
        resp = client.post("/api/v1/rag/documents", content=body_bytes, headers=headers)
        assert resp.status_code == 401
        assert "отозван" in resp.json()["detail"].lower()
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_submit_rag_document_revoked_agent_identity_rejected(client_keypair, client_x509_cert, mock_db_session):
    """Проверяет мгновенную блокировку запроса при отзыве идентификатора агента в Redis (HTTP 401)."""
    priv, _, _ = client_keypair
    _, cert_pem, _ = client_x509_cert

    # Отзываем субъект superadmin-workstation
    revoke_certificate_in_redis(agent_id="superadmin-workstation", reason="operator_fired")

    app.dependency_overrides[get_db] = lambda: mock_db_session
    try:
        client = TestClient(app)
        body_bytes = json.dumps({"document_title": "Test", "content": "Text"}).encode("utf-8")
        now_ts = int(time.time())
        nonce = f"nonce-{uuid.uuid4()}"
        canonical = compute_rag_canonical_digest(now_ts, nonce, body_bytes)
        sig = priv.sign(canonical, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        headers = {
            "Content-Type": "application/json",
            "X-Signature": base64.b64encode(sig).decode("ascii"),
            "X-Nonce": nonce,
            "X-Timestamp": str(now_ts),
            "X-Cert": cert_pem,
        }
        resp = client.post("/api/v1/rag/documents", content=body_bytes, headers=headers)
        assert resp.status_code == 401
        assert "отозван" in resp.json()["detail"].lower()
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_submit_rag_document_missing_cert_rejected(mock_db_session):
    """Проверяет отказ при отсутствии заголовка X-Cert (Fail-Closed, HTTP 401)."""
    app.dependency_overrides[get_db] = lambda: mock_db_session
    try:
        client = TestClient(app)
        body_bytes = json.dumps({"document_title": "Test", "content": "Text"}).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-Signature": "dummy",
            "X-Nonce": "dummy-nonce",
            "X-Timestamp": str(int(time.time())),
        }
        resp = client.post("/api/v1/rag/documents", content=body_bytes, headers=headers)
        assert resp.status_code == 401
        assert "обязателен" in resp.json()["detail"].lower() or "отсутствует" in resp.json()["detail"].lower()
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_submit_rag_document_3tier_enclave_chain_success(root_ca_fixture, mock_db_session):
    """Проверяет успешную 3-уровневую верификацию: Root CA -> Enclave CA -> Agent Cert."""
    ca_priv, ca_cert, _ = root_ca_fixture

    # 1. Выпускаем промежуточный сертификат Анклава
    enclave_priv = rsa.generate_private_key(65537, 2048)
    enclave_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Hardware Enclave CA"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    enclave_cert = (
        x509.CertificateBuilder()
        .subject_name(enclave_name)
        .issuer_name(ca_cert.subject)
        .public_key(enclave_priv.public_key())
        .serial_number(555001)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_priv, hashes.SHA256())
    )
    enclave_pem = enclave_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    # 2. Выпускаем сертификат агента в анклаве
    agent_priv = rsa.generate_private_key(65537, 2048)
    agent_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
        x509.NameAttribute(NameOID.COMMON_NAME, "agent_main_worker"),
    ])
    agent_cert = (
        x509.CertificateBuilder()
        .subject_name(agent_name)
        .issuer_name(enclave_cert.subject)
        .public_key(agent_priv.public_key())
        .serial_number(555002)
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(hours=24))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(enclave_priv, hashes.SHA256())
    )
    agent_pem = agent_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    app.dependency_overrides[get_db] = lambda: mock_db_session
    try:
        client = TestClient(app)
        body_dict = {
            "document_title": "Enclave Signed Report",
            "collection_name": "knowledge-main",
            "content": "Secret analysis inside SGX enclave."
        }
        body_bytes = json.dumps(body_dict).encode("utf-8")
        now_ts = int(time.time())
        nonce = f"enclave-nonce-{uuid.uuid4()}"

        canonical = compute_rag_canonical_digest(now_ts, nonce, body_bytes)
        sig = agent_priv.sign(
            canonical,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        sig_b64 = base64.b64encode(sig).decode("ascii")

        headers = {
            "Content-Type": "application/json",
            "X-Signature": sig_b64,
            "X-Nonce": nonce,
            "X-Timestamp": str(now_ts),
            "X-Cert": agent_pem,
            "X-Enclave-Cert": enclave_pem,
        }

        resp = client.post("/api/v1/rag/documents", content=body_bytes, headers=headers)
        assert resp.status_code == 201
        assert resp.json()["status"] == "QUEUED_FOR_INDEXING"
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_rag_documents_size_limit_unavailable_stores_and_serial_matching(
    client_keypair,
    client_x509_cert,
    mock_db_session,
    monkeypatch,
):
    """Отклоняет > 1 MiB (413), недоступные Redis/подпись квитанции (503) с откатом БД и hex-serial."""
    import re
    from src.admin.servers.app import security
    from src.admin.servers.app.routers import rag_documents as rag_docs
    from sqlalchemy import create_engine, event, select as sa_select
    from sqlalchemy.orm import Session, sessionmaker
    from sqlalchemy.pool import StaticPool

    priv, _, _ = client_keypair
    _, cert_pem, _ = client_x509_cert

    assert rag_docs._parse_cert_serial_matches(26, "00:1a") is True
    assert rag_docs._parse_cert_serial_matches(26, "0x1A") is True
    assert rag_docs._parse_cert_serial_matches(26, "27") is False

    def _signed_headers(body_bytes: bytes) -> dict[str, str]:
        now_ts = int(time.time())
        nonce = f"rag-gap-{uuid.uuid4()}"
        canonical = compute_rag_canonical_digest(now_ts, nonce, body_bytes)
        sig = priv.sign(
            canonical,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return {
            "Content-Type": "application/json",
            "X-Signature": base64.b64encode(sig).decode("ascii"),
            "X-Nonce": nonce,
            "X-Timestamp": str(now_ts),
            "X-Cert": cert_pem,
            "X-Proxy-Secret": os.environ["PROXY_INTERNAL_SECRET"],
            "X-Client-Cert-Verify": "SUCCESS",
            "X-Client-Cert-Subject": "CN=superadmin-workstation,O=FinancialAI",
            "X-Client-Cert-Serial": "100500",
        }

    client = TestClient(app)

    # 1. Документ > 1 MiB открытого UTF-8 отклоняется с 413 до записи в БД и MinIO
    oversize_body = json.dumps(
        {
            "document_title": "Oversized Doc",
            "collection_name": "knowledge-main",
            "content": "A" * (1024 * 1024 + 1),
        }
    ).encode("utf-8")
    app.dependency_overrides[get_db] = lambda: mock_db_session
    try:
        resp_big = client.post("/api/v1/rag/documents", content=oversize_body, headers=_signed_headers(oversize_body))
        assert resp_big.status_code == 413
        assert mock_db_session.documents == []

        # 2. Сбой sign_server_receipt -> HTTP 503 без записи в БД/MinIO/Redis
        orig_signer = rag_docs.sign_server_receipt
        monkeypatch.setattr(rag_docs, "sign_server_receipt", lambda _data: ("", "sha256:unknown"))
        ok_body = json.dumps(
            {
                "document_title": "Receipt Fail Doc",
                "collection_name": "knowledge-main",
                "content": "Normal content",
            }
        ).encode("utf-8")
        resp_nosig = client.post("/api/v1/rag/documents", content=ok_body, headers=_signed_headers(ok_body))
        assert resp_nosig.status_code == 503
        assert resp_nosig.json()["detail"] == "Подписание квитанции сервера недоступно"
        assert mock_db_session.documents == []
        del_body = json.dumps({"short_names": ["law_a"], "collection_name": "knowledge-main"}).encode("utf-8")
        resp_del_nosig = client.post(
            "/api/v1/rag/documents/delete", content=del_body, headers=_signed_headers(del_body)
        )
        assert resp_del_nosig.status_code == 503
        assert resp_del_nosig.json()["detail"] == "Подписание квитанции сервера недоступно"

        # 3. ReplayStoreUnavailable -> 503 на загрузке и удалении
        monkeypatch.setattr(rag_docs, "sign_server_receipt", orig_signer)
        large_delete = json.dumps({"short_names": ["a" * models.MAX_RAG_EVENT_CHARS]}).encode()
        response = client.post(
            "/api/v1/rag/documents/delete", content=large_delete, headers=_signed_headers(large_delete)
        )
        assert response.status_code == 413
        assert mock_db_session.logs == []
        accepted = json.dumps({"short_names": ["law_a"], "reason": "Замена редакции"}).encode()
        response = client.post(
            "/api/v1/rag/documents/delete", content=accepted, headers=_signed_headers(accepted)
        )
        assert response.status_code == 200
        details = json.loads(mock_db_session.logs[-1].details)
        assert details["reason"] == "Замена редакции"
        assert details["receipt_id"] == response.json()["receipt_id"]
        monkeypatch.setattr("src.common.security.crl.client_serial_is_revoked", lambda _s: False)
        if hasattr(server, "client_serial_is_revoked"):
            monkeypatch.setattr(server, "client_serial_is_revoked", lambda _s: False)
        orig_blacklist = security.redis_blacklist
        orig_strict = os.environ.get("STRICT_SECURITY")
        replay_broken_redis = MagicMock()
        replay_broken_redis.exists.return_value = 0
        replay_broken_redis.set.side_effect = ConnectionError("redis write unavailable")
        monkeypatch.setattr(security, "redis_blacklist", replay_broken_redis)
        monkeypatch.setenv("STRICT_SECURITY", "true")
        monkeypatch.setattr(rag_docs, "_get_external_services", lambda: (MagicMock(), replay_broken_redis))
        resp_replay_up = client.post("/api/v1/rag/documents", content=ok_body, headers=_signed_headers(ok_body))
        resp_replay_del = client.post(
            "/api/v1/rag/documents/delete", content=del_body, headers=_signed_headers(del_body)
        )
        assert resp_replay_up.status_code == 503
        assert resp_replay_up.json()["detail"] == "Сервис защиты от повторов временно недоступен"
        assert resp_replay_del.status_code == 503
        assert resp_replay_del.json()["detail"] == "Сервис защиты от повторов временно недоступен"
        monkeypatch.setattr(security, "redis_blacklist", orig_blacklist)
        if orig_strict is None:
            monkeypatch.delenv("STRICT_SECURITY", raising=False)
        else:
            monkeypatch.setenv("STRICT_SECURITY", orig_strict)
    finally:
        app.dependency_overrides.pop(get_db, None)

    # 4. Сбой lpush при удалении откатывает статус документа в БД обратно из repealed и возвращает 503
    from src.admin.servers.app.db.database import Base as AdminBase

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _register_sqlite_regexp(dbapi_conn, _conn_record) -> None:
        dbapi_conn.create_function(
            "REGEXP",
            2,
            lambda pattern, value: bool(re.search(pattern, value)) if value is not None else False,
        )

    AdminBase.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    try:
        with Session(engine) as seed:
            seed.add(
                models.Document(
                    filename="law_a.md",
                    file_hash="b" * 64,
                    agent_name="main",
                    status="completed",
                    system_name="law_a_01012026",
                    short_name="law_a",
                    raw_content="Body text",
                    message="indexed",
                )
            )
            seed.commit()

        class _SqliteAsyncAdapter:
            def __init__(self, sess: Session) -> None:
                self._s = sess

            def get_bind(self):
                return self._s.get_bind()

            def add(self, obj):
                self._s.add(obj)

            async def execute(self, stmt):
                return self._s.execute(stmt)

            async def commit(self):
                self._s.commit()

            async def rollback(self):
                self._s.rollback()

            async def refresh(self, obj):
                self._s.refresh(obj)

        from tests.helpers.memory_redis import MemoryRedis

        broken_redis = MemoryRedis()
        broken_redis.lpush = MagicMock(side_effect=RuntimeError("redis lpush down"))
        mock_minio = MagicMock()
        mock_minio.bucket_exists.return_value = True
        monkeypatch.setattr(rag_docs, "_get_external_services", lambda: (mock_minio, broken_redis))
        monkeypatch.setattr(security, "redis_blacklist", broken_redis)

        with session_factory() as sync_s:
            async_adapter = _SqliteAsyncAdapter(sync_s)
            app.dependency_overrides[get_db] = lambda: async_adapter
            try:
                del_body2 = json.dumps({"short_names": ["law_a"], "collection_name": "knowledge-main"}).encode(
                    "utf-8"
                )
                resp_del_fail = client.post(
                    "/api/v1/rag/documents/delete",
                    content=del_body2,
                    headers=_signed_headers(del_body2),
                )
                assert resp_del_fail.status_code == 503
                assert resp_del_fail.json()["detail"] == "Очередь векторизации недоступна, удаление не принято"
            finally:
                app.dependency_overrides.pop(get_db, None)

        assert mock_minio.put_object.call_count == 1

        with Session(engine) as check:
            doc = check.execute(sa_select(models.Document).where(models.Document.short_name == "law_a")).scalar_one()
            assert doc.status == "completed"
            assert doc.message == "indexed"
        mock_minio.remove_object.assert_called_once()
    finally:
        engine.dispose()
