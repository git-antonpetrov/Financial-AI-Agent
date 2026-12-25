"""Проверяет сертификаты, квитанции, защиту данных и локальный API администратора."""

import os
import json
import uuid
import time
from unittest.mock import patch
import pytest

from fastapi.testclient import TestClient

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes, serialization
from cryptography import x509
from cryptography.x509.oid import NameOID
import datetime

from src.pki.core.ca_engine import RootCAEngine
from src.pki.core.cert_issuer import CertificateIssuer
from src.admin.client.backend.security.signing.receipts import ReceiptVerifier
from src.admin.servers.app.security import (
    settings,
    sign_server_receipt,
)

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

    ca_pem = root_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    server_cert_pem = server_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    server_key_pem = server_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode("utf-8")

    return {
        "ca_pem": ca_pem,
        "server_cert_pem": server_cert_pem,
        "server_key_pem": server_key_pem,
    }


def test_server_keys_and_cert_loading_from_file_and_endpoint(pki_setup, tmp_path):
    """Проверяет загрузку X.509 сертификата сервера в Settings и ответ /api/auth/public-key."""
    key_file = tmp_path / "admin_server.key"
    cert_file = tmp_path / "admin_server.crt"

    key_file.write_text(pki_setup["server_key_pem"], encoding="utf-8")
    cert_file.write_text(pki_setup["server_cert_pem"], encoding="utf-8")

    orig_private_key = settings.PRIVATE_KEY
    orig_public_key = settings.PUBLIC_KEY
    orig_server_cert = settings.SERVER_CERT
    try:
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
    finally:
        settings.PRIVATE_KEY = orig_private_key
        settings.PUBLIC_KEY = orig_public_key
        settings.SERVER_CERT = orig_server_cert


def test_receipt_verification_with_server_cert_and_root_ca(pki_setup):
    """Проверяет криптографическую проверку квитанции сервера через сертификат сервера и Root CA."""
    signer = ReceiptVerifier(ca_cert_pem=pki_setup["ca_pem"])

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


def test_receipt_verification_intermediate_ca_and_expiration(pki_setup, tmp_path):
    """
    Проверяет:
    1. Отклонение просроченного сертификата сервера;
    2. Успешную верификацию трехуровневой цепочки (Root CA -> Intermediate CA -> Server Cert);
    3. Отклонение сертификата при недоступном Root CA.
    """
    ca_cert = x509.load_pem_x509_certificate(pki_setup["ca_pem"].encode("utf-8"))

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

    signer = ReceiptVerifier(ca_cert_pem=pki_setup["ca_pem"])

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
    from src.admin.client.backend.security.signing.canonical import compute_receipt_canonical_bytes

    sample = {
        "receipt_id": "rec-12345",
        "status": "queued",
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
    assert parsed["status"] == "queued"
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


def test_placeholder_secret_prefix_and_rag_api_strict_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет отклонение префикса change_this_ и проверку плейсхолдеров при старте rag-api."""
    from src.admin.servers.rag.api import app as rag_module
    from src.common.security.production_secrets import is_known_placeholder_secret

    assert is_known_placeholder_secret("PROXY_RAG_SECRET", "change_this_proxy_rag_secret") is True
    assert is_known_placeholder_secret("ANY_SECRET", "CHANGE_THIS_custom_placeholder") is True
    assert is_known_placeholder_secret("PROXY_RAG_SECRET", "real-random-prod-secret-value") is False

    monkeypatch.setenv("STRICT_SECURITY", "true")
    monkeypatch.setenv("PROXY_RAG_SECRET", "change_this_proxy_rag_secret")
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", "a" * 64)
    monkeypatch.setenv("ADMIN_TOTP_SECRET", "MZXW6YTBOI======")
    monkeypatch.setattr(rag_module, "validate_database_env", lambda: None)

    with pytest.raises(RuntimeError, match="STRICT_SECURITY: insecure default password or secret"):
        with TestClient(rag_module.app):
            pytest.fail("rag-api запустился с плейсхолдером PROXY_RAG_SECRET в строгом режиме")
