"""Проверяет mTLS, отзыв сертификатов, повтор nonce и подпись квитанций."""

import os
import sys
import json
import time
import uuid
import base64
from unittest.mock import MagicMock
import pytest

from fastapi import HTTPException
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

from src.admin.servers.app.app import app as app
from src.admin.servers.shared.security.mtls import _revoked_certs_memory
from src.admin.servers.app.security import (
    is_certificate_revoked_in_redis,
    record_admin_nonce_if_new,
    revoke_certificate_in_redis,
    settings,
    sign_server_receipt,
    verify_digital_signature,
    verify_mtls_client_identity,
)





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
def clean_test_state(root_ca_fixture, monkeypatch):
    """Очищает кэши nonces и отзывов перед каждым тестом и регистрирует доверенный Root CA."""
    _, ca_cert, _ = root_ca_fixture
    from src.admin.servers.shared.security import x509 as certificates

    monkeypatch.setattr(certificates, "_trusted_root_ca_cache", ca_cert)
    _revoked_certs_memory.clear()
    yield
    _revoked_certs_memory.clear()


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

    # Отзываем по отпечатку с префиксом и проверяем в обоих форматах (sha256: и голый hex)
    revoke_certificate_in_redis(fingerprint=fingerprint)
    assert is_certificate_revoked_in_redis(fingerprint=fingerprint) is True
    assert is_certificate_revoked_in_redis(fingerprint="aabbccddeeff") is True
    assert is_certificate_revoked_in_redis(fingerprint="AABBCCDDEEFF") is True
    assert is_certificate_revoked_in_redis(fingerprint="sha256:00000000") is False

    # Отзываем по голому hex-отпечатку и проверяем по формату sha256:<hex> из x509.py
    bare_fp = "112233445566"
    revoke_certificate_in_redis(fingerprint=bare_fp)
    assert is_certificate_revoked_in_redis(fingerprint=f"sha256:{bare_fp}") is True
    assert is_certificate_revoked_in_redis(fingerprint=bare_fp) is True


def test_certificate_revocation_normalizes_hex_and_decimal_serials():
    """Проверяет нормализацию серийных номеров в hex и десятичной форме при отзыве и проверке."""

    class _MemoryRedis:
        def __init__(self) -> None:
            self.keys: set[str] = set()

        def setex(self, key: str, _ttl: int, _value: str) -> None:
            self.keys.add(key)

        def publish(self, _channel: str, _message: str) -> None:
            pass

        def exists(self, key: str) -> int:
            return 1 if key in self.keys else 0

    fake_redis = _MemoryRedis()
    revoke_certificate_in_redis(serial="0a1b2c", redis_conn=fake_redis)

    # Проверяем через in-memory кэш и через Redis после очистки локального кэша.
    assert is_certificate_revoked_in_redis(serial="662316", redis_conn=fake_redis) is True
    assert is_certificate_revoked_in_redis(serial="a1b2c", redis_conn=fake_redis) is True
    assert is_certificate_revoked_in_redis(serial="0x0a1b2c", redis_conn=fake_redis) is True

    _revoked_certs_memory.clear()
    assert is_certificate_revoked_in_redis(serial="662316", redis_conn=fake_redis, require_redis=True) is True
    assert is_certificate_revoked_in_redis(serial="a1b2c", redis_conn=fake_redis, require_redis=True) is True
    assert is_certificate_revoked_in_redis(serial="0a1b2c", redis_conn=fake_redis, require_redis=True) is True
    assert is_certificate_revoked_in_redis(serial="deadbeef", redis_conn=fake_redis, require_redis=True) is False

    # Серийный номер с ведущим нулём не падает и находится по каноническим формам.
    revoke_certificate_in_redis(serial="012345", redis_conn=fake_redis)
    _revoked_certs_memory.clear()
    assert is_certificate_revoked_in_redis(serial="12345", redis_conn=fake_redis, require_redis=True) is True
    assert is_certificate_revoked_in_redis(serial="3039", redis_conn=fake_redis, require_redis=True) is True


def test_mtls_blocks_revoked_certificate():
    """Проверяет, что отозванный сертификат блокируется валидатором идентичности mTLS."""
    revoked_serial = "88884444"
    revoke_certificate_in_redis(serial=revoked_serial)

    from fastapi import Request
    scope = {
        "type": "http",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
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


def test_mtls_middleware_hides_internal_exception_details(monkeypatch):
    """Проверяет, что mtls_enforcement_middleware не раскрывает текст внутреннего исключения."""
    from fastapi.testclient import TestClient
    from src.admin.servers.app import app as app_module

    monkeypatch.setattr(settings, "REQUIRE_MTLS", True)

    def _boom(_request):
        raise RuntimeError("secret-internal-stack-token")

    monkeypatch.setattr(app_module, "verify_mtls_client_certificate", _boom)

    client = TestClient(app)
    resp = client.get("/api/auth/me")
    assert resp.status_code == 401
    assert resp.json() == {"detail": "mTLS verification failed"}
    assert "secret-internal-stack-token" not in resp.text
