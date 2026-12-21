"""Выбирает аппаратный или зарегистрированный ключ для загрузки документов."""

import base64
import time
import uuid
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ...platforms import security as platform
from ..certificates import (
    find_client_cert_in_windows_store,
    resolve_and_validate_client_certificate,
)
from ..identity import WindowsIdentity
from .canonical import compute_rag_canonical_digest
from .receipts import ReceiptVerifier


def _resolve_hardware_certificate(
    public_key: Any,
    cert_path: str | None,
    ca_cert_path: str | None,
) -> str:
    """Находит и проверяет клиентский сертификат, соответствующий открытому ключу TPM."""
    try:
        found = find_client_cert_in_windows_store(expected_public_key=public_key)
        if found:
            pem_data, _ = found
            validated_pem, _ = resolve_and_validate_client_certificate(
                cert_pem=pem_data,
                ca_cert_path=ca_cert_path,
                expected_public_key=public_key,
            )
            return validated_pem
    except Exception:
        pass
    pem_data, _ = resolve_and_validate_client_certificate(
        cert_path=cert_path,
        cert_pem=None,
        ca_cert_path=ca_cert_path,
        expected_public_key=public_key,
    )
    return pem_data


class ZeroTrustClientSigner:
    """
    Управляет клиентской криптографической подписью запросов к RAG API и валидацией квитанций сервера.
    В рабочих режимах подпись использует ключи, управляемые средствами Windows:
    - 'hardware': Строго аппаратный TPM 2.0 (Windows CNG). Используется по умолчанию.
    - 'windows_store': Выбранный неэкспортируемый ключ из системного хранилища Windows.
    """

    def __init__(
        self,
        mode: str = "hardware",
        cert_path: str | None = None,
        ca_cert_path: str | None = None,
        cert_pem: str | None = None,
        signing_scheme: str = "PSS",
        hardware_key_name: str = "FinancialAI_Admin_TPM_Key",
        require_biometrics: bool = False,
        windows_identity: WindowsIdentity | None = None,
    ) -> None:
        """Выбирает ключ и доверенный корень текущей операции."""
        self.mode = mode
        self.signing_scheme = signing_scheme
        self._active_bridge: platform.SigningKey
        if mode == "windows_store":
            if windows_identity is None:
                raise ValueError("Для выбранного режима требуется удостоверение Windows.")
            self._active_bridge = platform.registered_key(windows_identity)
        elif mode == "hardware":
            self._active_bridge = platform.hardware_key(
                key_name=hardware_key_name,
                require_biometrics=require_biometrics,
                cert_path=cert_path,
                cert_pem=cert_pem,
                ca_cert_path=ca_cert_path,
                certificate_resolver=lambda public_key: _resolve_hardware_certificate(
                    public_key,
                    cert_path=cert_path,
                    ca_cert_path=ca_cert_path,
                ),
            )

        else:
            raise ValueError("Требуется аппаратный ключ или удостоверение Windows.")
        self._verifier = ReceiptVerifier(ca_cert_path, windows_identity.ca_pem if windows_identity else None)

    def verify_server_receipt(
        self, receipt_data: dict[str, Any], server_signature_b64: str, trusted_server_cert_or_pubkey: str
    ) -> bool:
        """Проверяет квитанцию с ключом, полученным по защищённому каналу."""
        return self._verifier.verify_server_receipt(receipt_data, server_signature_b64, trusted_server_cert_or_pubkey)

    def get_certificate_pem(self) -> str:
        """Возвращает клиентский X.509 сертификат в формате PEM."""
        return self._active_bridge.get_certificate_pem()

    def sign(self, canonical_bytes: bytes) -> str:
        """Подписывает канонические байты и возвращает подпись в Base64."""
        return self._active_bridge.sign_digest(canonical_bytes, scheme=self.signing_scheme)

    def create_rag_request_headers(
        self,
        body_bytes: bytes,
        nonce: str | None = None,
        timestamp: int | None = None,
    ) -> dict[str, str]:
        """
        Формирует защитные заголовки Zero-Trust для отправки в POST /api/v2/rag/uploads:
        - X-Timestamp (Unix Epoch);
        - X-Nonce (одноразовый случайный идентификатор);
        - X-Signature (подпись канонического дайджеста);
        - X-Cert (клиентский сертификат).
        """
        req_ts = timestamp if timestamp is not None else int(time.time())
        req_nonce = nonce if nonce is not None else uuid.uuid4().hex

        canonical = compute_rag_canonical_digest(timestamp=req_ts, nonce=req_nonce, body_bytes=body_bytes)

        sig_b64 = self.sign(canonical)
        certificate_header = self.get_certificate_pem()
        if self.mode == "windows_store":
            certificate = x509.load_pem_x509_certificate(certificate_header.encode("ascii"))
            certificate_header = base64.b64encode(certificate.public_bytes(serialization.Encoding.DER)).decode("ascii")

        return {
            "X-Timestamp": str(req_ts),
            "X-Nonce": req_nonce,
            "X-Signature": sig_b64,
            "X-Cert": certificate_header,
        }
