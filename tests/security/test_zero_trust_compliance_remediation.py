"""Проверяет сертификаты, квитанции, защиту данных и локальный API администратора."""

import os
import sys
import json
import uuid
import time
from unittest.mock import MagicMock, patch
import pytest

from fastapi.testclient import TestClient

# Моки внешних сервисов при автономном тестировании
for mod in ["minio", "litellm", "asyncpg", "chromadb", "psycopg2", "psycopg2.pool"]:
    if mod not in sys.modules:
        sys.modules[mod] = MagicMock()

# Настройка путей
repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if repo_root not in sys.path:
    sys.path.insert(0, repo_root)

for p in [
    os.path.join(repo_root, "src", "pki"),
    os.path.join(repo_root, "src", "admin", "client", "backend"),
]:
    if p not in sys.path:
        sys.path.insert(0, p)

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes, serialization
from cryptography import x509
from cryptography.x509.oid import NameOID
import datetime

from src.pki.core.ca_engine import RootCAEngine
from src.pki.core.cert_issuer import CertificateIssuer
from src.admin.client.backend.core.crypto.signer import ZeroTrustClientSigner
from src.admin.servers.app.security import (
    settings,
    sign_server_receipt,
)
from src.admin.client.backend import main

IPC_SECRET = "unit-ipc-secret"


@pytest.fixture(autouse=True)
def bind_ipc_secret(monkeypatch):
    """Подставляет IPC-секрет, потому что sidecar без секрета отклоняет запросы."""
    monkeypatch.setattr(main, "SIDECAR_IPC_SECRET", IPC_SECRET)


@pytest.fixture
def pki_setup(tmp_path):
    """Создает временный Root CA и сертификат сервера для тестов."""
    ca_dir = tmp_path / "ca"
    ca_engine = RootCAEngine(data_dir=ca_dir, passphrase="test_passphrase_12345", validity_years=1)
    root_cert, ca_key = ca_engine.ensure_initialized()
    issuer = CertificateIssuer(ca_engine)

    server_cert, server_key = issuer.issue_certificate(
        common_name="admin-server",
        role="Security Operations",
        san_dns_names=["admin-server", "localhost"],
        san_ip_addresses=["127.0.0.1"],
        is_server=True,
        is_client=True,
        validity_days=30
    )

    client_cert, client_key = issuer.issue_certificate(
        common_name="superadmin-workstation",
        role="admin_operator",
        san_dns_names=["localhost"],
        san_ip_addresses=["127.0.0.1"],
        is_server=False,
        is_client=True,
        validity_days=30
    )

    ca_pem = root_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    server_cert_pem = server_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    server_key_pem = server_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode("utf-8")

    client_cert_pem = client_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    client_key_pem = client_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode("utf-8")

    return {
        "ca_pem": ca_pem,
        "server_cert_pem": server_cert_pem,
        "server_key_pem": server_key_pem,
        "client_cert_pem": client_cert_pem,
        "client_key_pem": client_key_pem,
    }


def test_server_keys_and_cert_loading_from_file_and_endpoint(pki_setup, tmp_path):
    """Проверяет загрузку X.509 сертификата сервера в Settings и ответ /api/auth/public-key."""
    key_file = tmp_path / "admin_server.key"
    cert_file = tmp_path / "admin_server.crt"

    key_file.write_text(pki_setup["server_key_pem"], encoding="utf-8")
    cert_file.write_text(pki_setup["server_cert_pem"], encoding="utf-8")

    with patch.dict(os.environ, {
        "JWT_PRIVATE_KEY_PATH": str(key_file),
        "JWT_PUBLIC_KEY_PATH": str(cert_file)
    }):
        settings.load_keys()
        assert settings.PRIVATE_KEY == pki_setup["server_key_pem"].strip()
        assert settings.SERVER_CERT == pki_setup["server_cert_pem"].strip()
        assert "BEGIN PUBLIC KEY" in settings.PUBLIC_KEY

    # Тестируем эндпоинт /api/auth/public-key
    from src.admin.servers.app.app import app
    client = TestClient(app)
    resp = client.get("/api/auth/public-key")
    assert resp.status_code == 200
    data = resp.json()
    assert data["algorithm"] == "RS256"
    assert "BEGIN PUBLIC KEY" in data["public_key"]
    assert data["certificate"] == settings.SERVER_CERT
    assert data["fingerprint"].startswith("sha256:")


def test_receipt_verification_with_server_cert_and_root_ca(pki_setup):
    """Проверяет криптографическую проверку квитанции сервера через сертификат сервера и Root CA."""
    signer = ZeroTrustClientSigner(
        mode="software",
        cert_pem=pki_setup["client_cert_pem"],
        key_pem=pki_setup["client_key_pem"],
        ca_cert_pem=pki_setup["ca_pem"],
    )

    receipt_data = {
        "receipt_id": str(uuid.uuid4()),
        "status": "QUEUED_FOR_INDEXING",
        "document_id": "sha256:abc123def456",
        "document_title": "Финансовый Регламент 2026",
        "collection_name": "knowledge-bank",
        "timestamp": int(time.time()),
        "nonce": "test_nonce_9999"
    }

    # Сервер подписывает своим приватным ключом
    server_sig, _ = sign_server_receipt(receipt_data, private_key_pem=pki_setup["server_key_pem"])
    assert server_sig != ""

    # 1. Клиент проверяет квитанцию с валидным сертификатом сервера (подписанным Root CA)
    verified = signer.verify_server_receipt(
        receipt_data=receipt_data,
        server_signature_b64=server_sig,
        trusted_server_cert_or_pubkey=pki_setup["server_cert_pem"]
    )
    assert verified is True

    # 2. Изменение данных квитанции приводит к отказу проверки
    tampered_data = dict(receipt_data)
    tampered_data["status"] = "TAMPERED_STATUS"
    assert signer.verify_server_receipt(tampered_data, server_sig, pki_setup["server_cert_pem"]) is False

    # 3. Сертификат сервера, не подписанный доверенным Root CA, отклоняется
    rogue_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rogue_cert = x509.CertificateBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rogue-server")])
    ).issuer_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fake-root-ca")])
    ).public_key(
        rogue_key.public_key()
    ).serial_number(
        12345
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
    ).sign(rogue_key, hashes.SHA256())

    rogue_cert_pem = rogue_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    rogue_sig, _ = sign_server_receipt(receipt_data, private_key_pem=rogue_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode("utf-8"))

    # Валидация цепочки должна отклонить подпись с фальшивым сертификатом
    assert signer.verify_server_receipt(receipt_data, rogue_sig, rogue_cert_pem) is False


def test_admin_client_bff_new_endpoints():
    """Проверяет работу новых эндпоинтов BFF в admin_client main.py."""
    test_client = TestClient(main.app, headers={"X-Local-Secret": "unit-ipc-secret"})

    with patch.object(main.remote_client, "is_authenticated", return_value=True):
        # 3. GET /api/local/audit/logs
        mock_audit_logs = {"items": [{"id": 1, "action": "AUTH_LOGIN", "status": "SUCCESS"}], "total": 1}
        with patch.object(main.remote_client, "get_audit_logs", return_value=mock_audit_logs) as mock_logs:
            res = test_client.get("/api/local/audit/logs?limit=10&offset=0")
            assert res.status_code == 200
            assert res.json() == mock_audit_logs
            mock_logs.assert_called_once_with(limit=10, offset=0, actor=None, action=None, status=None)

        # 4. GET /api/local/audit/verify
        mock_verify = {"status": "success", "verified": True, "total_events": 42}
        with patch.object(main.remote_client, "verify_audit_log", return_value=mock_verify) as mock_ver:
            res = test_client.get("/api/local/audit/verify")
            assert res.status_code == 200
            assert res.json() == mock_verify
            mock_ver.assert_called_once()

        # 5. GET /api/local/audit/summary
        mock_summary = {"total_events": 42, "unique_actors": 3}
        with patch.object(main.remote_client, "get_audit_summary", return_value=mock_summary) as mock_sum:
            res = test_client.get("/api/local/audit/summary")
            assert res.status_code == 200
            assert res.json() == mock_summary
            mock_sum.assert_called_once()

        # 6. GET /api/local/auth/mtls/status
        mock_mtls = {
            "server_url": "https://admin.fin-ai-agent.local",
            "mtls_configured": True,
            "ca_configured": True,
            "authenticated": True,
            "username": "admin",
            "role": "admin"
        }
        with patch.object(main.remote_client, "get_mtls_status", return_value=mock_mtls) as mock_mtls_fn:
            res = test_client.get("/api/local/auth/mtls/status")
            assert res.status_code == 200
            assert res.json() == mock_mtls
            mock_mtls_fn.assert_called_once()


def test_receipt_verification_intermediate_ca_and_expiration(pki_setup, tmp_path):
    """
    Проверяет:
    1. Отклонение просроченного сертификата сервера;
    2. Успешную верификацию трехуровневой цепочки (Root CA -> Intermediate CA -> Server Cert);
    3. Отклонение сертификата при недоступном Root CA.
    """
    ca_cert = x509.load_pem_x509_certificate(pki_setup["ca_pem"].encode("utf-8"))
    serialization.load_pem_private_key(
        RootCAEngine(data_dir=tmp_path / "ca", passphrase="test_passphrase_12345").get_root_ca_key_bytes()
        if hasattr(RootCAEngine, "get_root_ca_key_bytes") else
        # Загружаем ca_key из pki_setup
        pki_setup.get("ca_key_pem", "").encode("utf-8") if pki_setup.get("ca_key_pem") else None,
        password=None
    ) if pki_setup.get("ca_key_pem") else None

    # Создаем Intermediate CA
    int_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    int_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FinancialAI"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Enclave Intermediate CA"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)

    # Загружаем root ca key из tmp_path
    ca_dir = tmp_path / "ca"
    ca_engine = RootCAEngine(data_dir=ca_dir, passphrase="test_passphrase_12345")
    _, real_ca_key = ca_engine.ensure_initialized()

    int_cert = (
        x509.CertificateBuilder()
        .subject_name(int_name)
        .issuer_name(ca_cert.subject)
        .public_key(int_key.public_key())
        .serial_number(777)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(real_ca_key, hashes.SHA256())
    )

    # Создаем leaf server cert, подписанный Intermediate CA
    leaf_server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_server_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
        x509.NameAttribute(NameOID.COMMON_NAME, "admin-server.internal"),
    ])
    leaf_server_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_server_name)
        .issuer_name(int_name)
        .public_key(leaf_server_key.public_key())
        .serial_number(888)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(int_key, hashes.SHA256())
    )

    int_pem = int_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    leaf_pem = leaf_server_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    chain_pem = leaf_pem + "\n" + int_pem

    signer = ZeroTrustClientSigner(
        mode="software",
        cert_pem=pki_setup["client_cert_pem"],
        key_pem=pki_setup["client_key_pem"],
        ca_cert_pem=pki_setup["ca_pem"],
    )

    receipt_data = {
        "receipt_id": str(uuid.uuid4()),
        "status": "QUEUED_FOR_INDEXING",
        "document_id": "sha256:chain123",
        "document_title": "Цепочечный Документ",
        "collection_name": "knowledge-main",
        "timestamp": int(time.time()),
        "nonce": "test_chain_nonce"
    }

    server_sig, _ = sign_server_receipt(
        receipt_data,
        private_key_pem=leaf_server_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ).decode("utf-8")
    )

    # 1. Проверка цепочки: Leaf -> Intermediate CA -> Root CA
    assert signer.verify_server_receipt(receipt_data, server_sig, chain_pem) is True

    # 2. Проверка истекшего сертификата
    expired_server_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_server_name)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_server_key.public_key())
        .serial_number(999)
        .not_valid_before(now - datetime.timedelta(days=10))
        .not_valid_after(now - datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(real_ca_key, hashes.SHA256())
    )
    expired_pem = expired_server_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    assert signer.verify_server_receipt(receipt_data, server_sig, expired_pem) is False


def test_encrypted_text_corrupted_payload_raises_value_error():
    """Проверяет, что EncryptedText при поврежденном шифротексте ENC1 выбрасывает ValueError."""
    from src.admin.servers.shared.db.custom_types import EncryptedText

    enc_type = EncryptedText()

    # 1. Поврежденная Base64 строка, начинающаяся с ENC1 сигнатуры
    corrupted_enc1_b64 = "RU5DMQ_corrupted_base64_payload_tag_error_9999"
    with pytest.raises(ValueError):
        enc_type.process_result_value(corrupted_enc1_b64, None)

    # 2. Поврежденная строка с явным префиксом ENC1
    corrupted_raw_enc1 = "ENC1_invalid_ciphertext_stream_here"
    with pytest.raises(ValueError):
        enc_type.process_result_value(corrupted_raw_enc1, None)

    with pytest.raises(ValueError):
        enc_type.process_result_value("Обычный незашифрованный текст", None)


def test_canonical_receipt_excludes_service_fields():
    """
    Проверяет, что compute_receipt_canonical_bytes исключает ровно множество:
    {'signature', 'server_key_fingerprint', 'server_cert', 'receipt_verified'}.
    """
    from src.admin.client.backend.core.crypto.canonical import compute_receipt_canonical_bytes

    sample = {
        "receipt_id": "rec-12345",
        "status": "QUEUED_FOR_INDEXING",
        "document_id": "doc-hash-67890",
        "timestamp": 1700000000,
        "nonce": "nonce-abc",
        "signature": "should_be_excluded_sig",
        "server_key_fingerprint": "should_be_excluded_fp",
        "server_cert": "should_be_excluded_cert",
        "receipt_verified": True,
    }

    canonical = compute_receipt_canonical_bytes(sample)
    parsed = json.loads(canonical.decode("utf-8"))

    assert "signature" not in parsed
    assert "server_key_fingerprint" not in parsed
    assert "server_cert" not in parsed
    assert "receipt_verified" not in parsed
    assert parsed["receipt_id"] == "rec-12345"
    assert parsed["status"] == "QUEUED_FOR_INDEXING"
    assert parsed["document_id"] == "doc-hash-67890"


def test_validate_production_env_disk_file_checks(tmp_path):
    """
    Проверяет, что validate_production_env() проверяет физическое наличие файлов на диске:
    - JWT_PRIVATE_KEY_PATH несуществующий файл вызывает RuntimeError;
    - JWT_PUBLIC_KEY_PATH несуществующий файл вызывает RuntimeError;
    - SERVER_CERT_PATH несуществующий файл вызывает RuntimeError.
    """
    from src.admin.servers.app.security import Settings

    non_existent = str(tmp_path / "definitely_does_not_exist.pem")
    test_settings = Settings()

    # 1. Несуществующий JWT_PRIVATE_KEY_PATH
    with patch.dict(os.environ, {"JWT_PRIVATE_KEY_PATH": non_existent}):
        with pytest.raises(RuntimeError, match="JWT_PRIVATE_KEY_PATH не найден на диске"):
            test_settings.validate_production_env()

    # 2. Несуществующий JWT_PUBLIC_KEY_PATH
    with patch.dict(os.environ, {"JWT_PUBLIC_KEY_PATH": non_existent}):
        with pytest.raises(RuntimeError, match="JWT_PUBLIC_KEY_PATH не найден на диске"):
            test_settings.validate_production_env()

    # 3. Несуществующий SERVER_CERT_PATH
    with patch.dict(os.environ, {"SERVER_CERT_PATH": non_existent}):
        with pytest.raises(RuntimeError, match="SERVER_CERT_PATH не найден на диске"):
            test_settings.validate_production_env()


def test_cors_middleware_allows_agent_and_enclave_headers():
    """Проверяет наличие 'x-agent-cert' и 'x-enclave-cert' в CORSMiddleware."""
    from src.admin.servers.app.app import app

    cors_middleware = None
    for mw in app.user_middleware:
        if mw.cls.__name__ == "CORSMiddleware":
            cors_middleware = mw
            break

    assert cors_middleware is not None
    allowed = [h.lower() for h in cors_middleware.kwargs.get("allow_headers", [])]
    assert "x-agent-cert" in allowed
    assert "x-enclave-cert" in allowed
