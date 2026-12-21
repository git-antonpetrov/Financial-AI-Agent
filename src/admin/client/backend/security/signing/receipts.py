"""Проверяет подпись серверной квитанции."""

import base64
import datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from .canonical import compute_receipt_canonical_bytes


class ReceiptVerifier:
    """Проверяет квитанции относительно доверенного корня сеанса."""

    def __init__(self, ca_cert_path: str | None = None, ca_cert_pem: str | None = None) -> None:
        """Сохраняет источник доверия для проверки цепочки."""
        self.ca_cert_path = ca_cert_path
        self._ca_cert_pem = ca_cert_pem

    def _certificate_key(self, chain: bytes) -> Any:
        """Проверяет сроки и цепочку до закреплённого корня текущей сессии."""
        if self._ca_cert_pem:
            root_pem = self._ca_cert_pem.encode("ascii")
        elif self.ca_cert_path:
            root_pem = Path(self.ca_cert_path).read_bytes()
        else:
            raise ValueError("Не задан доверенный корневой сертификат")
        root = x509.load_pem_x509_certificate(root_pem)
        leaf, *intermediates = x509.load_pem_x509_certificates(chain)
        now = datetime.datetime.now(datetime.UTC)
        for cert in (leaf, *intermediates, root):
            if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
                raise ValueError("Сертификат вне срока действия")
        current = leaf
        while current.issuer != root.subject:
            issuer = next((cert for cert in intermediates if cert.subject == current.issuer), None)
            if issuer is None:
                raise ValueError("Неполная цепочка сертификатов")
            current.verify_directly_issued_by(issuer)
            intermediates.remove(issuer)
            current = issuer
        current.verify_directly_issued_by(root)
        return leaf.public_key()

    def _server_key(self, source: str) -> Any:
        """Разбирает открытый ключ или цепочку из защищённого ответа сервера."""
        pem = source.strip().encode("ascii")
        if not pem.startswith(b"-----"):
            pem = base64.b64decode(pem, validate=True)
        if pem.startswith(b"-----BEGIN CERTIFICATE-----"):
            return self._certificate_key(pem)
        return serialization.load_pem_public_key(pem)

    def verify_server_receipt(
        self,
        receipt_data: dict[str, Any],
        server_signature_b64: str,
        trusted_server_cert_or_pubkey: str,
    ) -> bool:
        """Проверяет подпись квитанции только с явно переданным материалом доверия."""
        if not server_signature_b64 or not trusted_server_cert_or_pubkey:
            return False
        try:
            key = self._server_key(trusted_server_cert_or_pubkey)
            signature = base64.b64decode(server_signature_b64.strip(), validate=True)
            data = compute_receipt_canonical_bytes(receipt_data)
            if isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
                return True
            if isinstance(key, rsa.RSAPublicKey):
                for scheme in (
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH),
                    padding.PKCS1v15(),
                ):
                    try:
                        key.verify(signature, data, scheme, hashes.SHA256())
                        return True
                    except InvalidSignature:
                        continue
        except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError, OSError):
            return False
        return False
