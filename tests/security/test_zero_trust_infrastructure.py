"""Проверяет матрицу отказов mTLS и сквозной пайплайн подписи и шифрования RAG."""

import hashlib
import os
from pathlib import Path
import time
import uuid

from fastapi import HTTPException, Request
import pytest

from src.admin.client.backend.security.signing.canonical import compute_rag_canonical_digest
from src.admin.client.backend.security.signing.signer import ZeroTrustClientSigner
from src.admin.document_processing.contracts.upload import Receipt, SignedReceipt
from src.admin.servers.app.security import (
    decrypt_data_at_rest,
    encrypt_data_at_rest,
    revoke_certificate_in_redis,
    settings,
    sign_server_receipt,
    verify_digital_signature,
    verify_mtls_client_identity,
)
from src.admin.servers.shared.security.mtls import _revoked_certs_memory
from src.pki.bootstrap_pki import bootstrap_pki
from src.pki.core.ca_engine import RootCAEngine
from src.pki.core.cert_issuer import CertificateIssuer


@pytest.fixture(autouse=True)
def reset_security_state():
    """Сбрасывает состояние списков отзыва и кэша одноразовых nonce перед каждым тестом."""
    _revoked_certs_memory.clear()
    orig_require_mtls = settings.REQUIRE_MTLS
    orig_allowed_subjects = list(settings.ALLOWED_MTLS_SUBJECTS)
    orig_allowed_issuers = list(settings.ALLOWED_MTLS_ISSUERS)
    yield
    _revoked_certs_memory.clear()
    settings.REQUIRE_MTLS = orig_require_mtls
    settings.ALLOWED_MTLS_SUBJECTS = orig_allowed_subjects
    settings.ALLOWED_MTLS_ISSUERS = orig_allowed_issuers


def test_ingress_mtls_verification_matrix():
    """Тестирует матрицу сценариев mTLS аутентификации в verify_mtls_client_identity."""
    settings.REQUIRE_MTLS = True
    settings.ALLOWED_MTLS_SUBJECTS = ["CN=superadmin-workstation", "superadmin-workstation"]
    settings.ALLOWED_MTLS_ISSUERS = ["Zero-Trust Root CA"]

    # 1. Успешный запрос с валидным сертификатом и авторизованным Subject
    valid_req = Request({
        "type": "http",
        "method": "POST",
        "url": "http://testserver/api/v2/rag/uploads",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
            (b"x-client-cert-verify", b"SUCCESS"),
            (b"x-client-cert-subject", b"CN=superadmin-workstation"),
            (b"x-client-cert-issuer", b"CN=Zero-Trust Root CA"),
            (b"x-client-cert-serial", b"4001"),
            (b"x-client-cert-fingerprint", b"AA:BB:CC:DD:11:22:33:44"),
        ]
    })
    identity = verify_mtls_client_identity(valid_req)
    assert identity["verified"] is True
    assert identity["common_name"] == "superadmin-workstation"
    assert identity["serial"] == "4001"

    # 2. Ошибка: Верификация сертификата на Caddy провалена (FAILED) -> HTTP 401
    failed_verify_req = Request({
        "type": "http",
        "method": "POST",
        "url": "http://testserver/api/v2/rag/uploads",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
            (b"x-client-cert-verify", b"FAILED: self-signed certificate in chain"),
            (b"x-client-cert-subject", b"CN=superadmin-workstation"),
        ]
    })
    with pytest.raises(HTTPException) as exc_info:
        verify_mtls_client_identity(failed_verify_req)
    assert exc_info.value.status_code == 401

    # 3. Ошибка: Заголовок верификации отсутствует при обязательном mTLS -> HTTP 401
    missing_cert_req = Request({
        "type": "http",
        "method": "POST",
        "url": "http://testserver/api/v2/rag/uploads",
        "headers": []
    })
    with pytest.raises(HTTPException) as exc_info:
        verify_mtls_client_identity(missing_cert_req)
    assert exc_info.value.status_code == 401

    # 4. Ошибка: Сертификат валиден, но Subject не входит в белый список -> HTTP 403
    unauthorized_subject_req = Request({
        "type": "http",
        "method": "POST",
        "url": "http://testserver/api/v2/rag/uploads",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
            (b"x-client-cert-verify", b"SUCCESS"),
            (b"x-client-cert-subject", b"CN=untrusted-client-device"),
            (b"x-client-cert-issuer", b"CN=Zero-Trust Root CA"),
            (b"x-client-cert-serial", b"9999"),
        ]
    })
    with pytest.raises(HTTPException) as exc_info:
        verify_mtls_client_identity(unauthorized_subject_req)
    assert exc_info.value.status_code == 403

    # 5. Ошибка: Сертификат отозван в CRL (Redis / In-memory) -> HTTP 401
    revoke_certificate_in_redis(serial="4001", reason="compromised")
    with pytest.raises(HTTPException) as exc_info:
        verify_mtls_client_identity(valid_req)
    assert exc_info.value.status_code == 401
    assert "отозван" in exc_info.value.detail.lower()


def test_e2e_rag_signing_and_encrypted_pipeline(tmp_path, monkeypatch):
    """
    Сквозной E2E тест:
    1. Инициализация PKI;
    2. Подписание запроса клиентом (ZeroTrustClientSigner);
    3. Проверка цифровой подписи сервером;
    4. Защита от модификации тела (tampering prevention);
    5. Конвертное шифрование текста AES-256-GCM Data-at-Rest;
    6. Формирование сервером квитанции AckReceipt и ее верификация клиентом.
    """
    for env_name in (
        "BANK_CERTS_DIR",
        "ADMIN_CERTS_DIR",
        "ADMIN_CLIENT_CERTS_DIR",
        "CA_PUBLIC_DIR",
        "EDGE_CERTS_DIR",
        "CADDY_INTERNAL_CERTS_DIR",
        "AGENT_RUNTIME_CERTS_DIR",
        "POSTGRES_CERTS_DIR",
        "REDIS_CERTS_DIR",
        "MINIO_CERTS_DIR",
        "ENCLAVE_CERTS_DIR",
    ):
        monkeypatch.delenv(env_name, raising=False)
    data_dir = tmp_path / "ca_data"
    export_dir = tmp_path / "certs_export"
    passphrase = "StrictProductionPassphrase_E2E_2026!"

    bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=True)

    client_cert = tmp_path / "admin_client.crt"
    client_key = tmp_path / "admin_client.key"
    issuer = CertificateIssuer(RootCAEngine(data_dir, passphrase))
    cert, key = issuer.issue_certificate(
        common_name="superadmin-workstation",
        role="admin_operator",
        is_server=False,
        is_client=True,
    )
    issuer.save_cert_and_key(cert, key, client_cert, client_key)
    client_cert_path = str(client_cert)
    server_cert_path = str(export_dir / "admin_server.crt")
    server_key_path = str(export_dir / "admin_server.key")
    ca_cert_path = str(export_dir / "ca.crt")

    # 1. Инициализация клиента
    from tests.helpers.crypto_material import bind_windows_certificate

    identity = bind_windows_certificate(monkeypatch, client_cert.read_text(), Path(ca_cert_path).read_text(), key)
    signer = ZeroTrustClientSigner(mode="windows_store", windows_identity=identity)

    body_bytes = b'{"document_title":"Security Policy","collection_name":"main","content":"Zero Trust Banking Spec"}'
    req_headers = signer.create_rag_request_headers(body_bytes=body_bytes)

    assert "X-Signature" in req_headers
    assert "X-Nonce" in req_headers
    assert "X-Timestamp" in req_headers

    # 2. Сервер проверяет цифровую подпись
    canonical = compute_rag_canonical_digest(
        timestamp=int(req_headers["X-Timestamp"]),
        nonce=req_headers["X-Nonce"],
        body_bytes=body_bytes
    )
    is_valid = verify_digital_signature(
        public_key_or_cert=Path(client_cert_path).read_text(encoding="utf-8"),
        signature_b64=req_headers["X-Signature"],
        data_bytes=canonical
    )
    assert is_valid is True, "Подпись клиента должна быть успешно верифицирована сервером"

    # 3. Защита от фальсификации (Tampering): изменение даже одного байта делает подпись невалидной
    tampered_body = b'{"document_title":"Security Policy","collection_name":"main","content":"Tampered Content!"}'
    tampered_canonical = compute_rag_canonical_digest(
        timestamp=int(req_headers["X-Timestamp"]),
        nonce=req_headers["X-Nonce"],
        body_bytes=tampered_body
    )
    is_tampered_valid = verify_digital_signature(
        public_key_or_cert=Path(client_cert_path).read_text(encoding="utf-8"),
        signature_b64=req_headers["X-Signature"],
        data_bytes=tampered_canonical
    )
    assert is_tampered_valid is False, "Подпись под модифицированными данными должна быть отклонена"

    # 4. Проверка шифрования Data-at-Rest в PostgreSQL (AES-256-GCM)
    raw_text = "Конфиденциальный финансовый регламент банка"
    encrypted_bytes = encrypt_data_at_rest(raw_text)

    # Проверка формата конверта ENC1
    assert encrypted_bytes.startswith(b"ENC1")
    assert raw_text.encode("utf-8") not in encrypted_bytes

    decrypted_bytes = decrypt_data_at_rest(encrypted_bytes)
    assert decrypted_bytes.decode("utf-8") == raw_text

    # Повреждение зашифрованных данных вызывает ошибку проверки аутентичности (AEAD Auth Tag)
    corrupted_payload = bytearray(encrypted_bytes)
    corrupted_payload[-1] ^= 0xFF
    with pytest.raises(Exception):
        decrypt_data_at_rest(bytes(corrupted_payload))

    # 5. Формирование сервером квитанции по v2-контракту Receipt / SignedReceipt
    body_digest = hashlib.sha256(body_bytes).hexdigest()
    receipt = Receipt(
        upload_id=str(uuid.uuid4()),
        receipt_id=str(uuid.uuid4()),
        manifest_sha256=body_digest,
        status="queued",
        original_offset=len(body_bytes),
        artifact_offset=0,
        route="extraction",
        document_id=str(uuid.uuid4()),
        revision_id=str(uuid.uuid4()),
    )
    signed_receipt = SignedReceipt(
        receipt=receipt,
        timestamp=int(time.time()),
        nonce=req_headers["X-Nonce"],
        request_sha256=body_digest,
    )
    receipt_data = signed_receipt.model_dump(mode="json")

    server_key_pem = Path(server_key_path).read_text(encoding="utf-8")
    server_sig, server_fp = sign_server_receipt(receipt_data, private_key_pem=server_key_pem)
    assert server_sig != ""
    assert server_fp.startswith("sha256:")

    # 6. Клиент проверяет подлинность квитанции сервера
    server_cert_pem = Path(server_cert_path).read_text(encoding="utf-8")
    receipt_verified = signer.verify_server_receipt(
        receipt_data=receipt_data,
        server_signature_b64=server_sig,
        trusted_server_cert_or_pubkey=server_cert_pem
    )
    assert receipt_verified is True, "Клиент должен подтвердить криптографическую квитанцию сервера"

    # Фальсификация квитанции отвергается
    fake_receipt = {**receipt_data, "receipt": {**receipt_data["receipt"], "status": "failed"}}
    fake_verified = signer.verify_server_receipt(
        receipt_data=fake_receipt,
        server_signature_b64=server_sig,
        trusted_server_cert_or_pubkey=server_cert_pem
    )
    assert fake_verified is False, "Сфальсифицированная квитанция должна быть отвергнута"
