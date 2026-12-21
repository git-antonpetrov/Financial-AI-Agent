"""Проверяет выбор ключа и подлинность квитанций."""

import base64
import time
import uuid

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from src.admin.client.backend.platforms.windows.tpm import HardwareSigningBridge
from src.admin.client.backend.security.signing.canonical import compute_receipt_canonical_bytes
from src.admin.client.backend.security.signing.receipts import ReceiptVerifier
from src.admin.client.backend.security.signing.signer import ZeroTrustClientSigner


@pytest.fixture
def sample_server_keypair():
    """Генерирует пару ключей сервера для эмуляции подписи квитанций."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = (
        priv.public_key()
        .public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("utf-8")
    )
    return priv, priv_pem, pub_pem


def test_hardware_signing_bridge_tpm_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет отказ без TPM до инициализации ключа пользователя."""
    assert isinstance(HardwareSigningBridge.is_tpm_available(), bool)
    monkeypatch.setattr(HardwareSigningBridge, "is_tpm_available", lambda: False)
    with pytest.raises(RuntimeError, match="TPM|Secure Enclave|Keychain"):
        ZeroTrustClientSigner(mode="hardware")


def test_unknown_mode_fails_closed() -> None:
    """Отклоняет режимы вне аппаратного ключа и зарегистрированного удостоверения."""
    with pytest.raises(ValueError):
        ZeroTrustClientSigner(mode="unknown")
    with pytest.raises(ValueError):
        ZeroTrustClientSigner(mode="windows_store")


def test_zero_trust_client_server_receipt_verification_and_tampering(sample_server_keypair):
    """Проверяет верификацию серверной квитанции AckReceipt и обнаружение ее модификации."""
    server_priv, _, server_pub_pem = sample_server_keypair
    signer = ReceiptVerifier()

    receipt_data = {
        "receipt_id": str(uuid.uuid4()),
        "status": "QUEUED_FOR_INDEXING",
        "document_id": "sha256-hash-12345",
        "document_title": "Annual Audit",
        "collection_name": "knowledge-main",
        "timestamp": int(time.time()),
        "nonce": "test-nonce-777",
    }

    # Сервер подписывает каноническую квитанцию
    canonical_receipt = compute_receipt_canonical_bytes(receipt_data)
    server_sig_bytes = server_priv.sign(
        canonical_receipt,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    server_sig_b64 = base64.b64encode(server_sig_bytes).decode("ascii")

    # 1. Корректная квитанция успешно проходит проверку клиентом
    is_valid = signer.verify_server_receipt(
        receipt_data=receipt_data, server_signature_b64=server_sig_b64, trusted_server_cert_or_pubkey=server_pub_pem
    )
    assert is_valid is True

    # 2. Модифицированная квитанция (подмена статуса) отклоняется
    tampered_receipt = dict(receipt_data)
    tampered_receipt["status"] = "FORGED_STATUS"
    assert (
        signer.verify_server_receipt(
            receipt_data=tampered_receipt,
            server_signature_b64=server_sig_b64,
            trusted_server_cert_or_pubkey=server_pub_pem,
        )
        is False
    )

    # 3. Поддельная подпись отклоняется
    assert (
        signer.verify_server_receipt(
            receipt_data=receipt_data,
            server_signature_b64="bad-signature-base64",
            trusted_server_cert_or_pubkey=server_pub_pem,
        )
        is False
    )
