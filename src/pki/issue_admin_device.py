"""Выпускает сертификат административного устройства по одобренному PKCS#10."""

import argparse
from contextlib import closing
from datetime import UTC, datetime
import hashlib
import hmac
import os
from pathlib import Path
import re
import sqlite3
import sys

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

if __package__:
    from .core import CertificateIssuer, RootCAEngine
else:
    from core import CertificateIssuer, RootCAEngine


MAX_CSR_BYTES = 16_384
SHA256_HEX_PATTERN = re.compile(r"[0-9a-fA-F]{64}")
REGISTRY_SCHEMA = """
CREATE TABLE IF NOT EXISTS admin_device_certificates (
    issuer_sha256 TEXT NOT NULL,
    csr_sha256 TEXT NOT NULL,
    serial TEXT NOT NULL,
    certificate_pem BLOB NOT NULL,
    PRIMARY KEY (issuer_sha256, csr_sha256),
    UNIQUE (issuer_sha256, serial)
)
"""


class DeviceIssuanceError(ValueError):
    """Обозначает отказ офлайн-выпуска с причиной для оператора."""


def load_device_request(csr_bytes: bytes) -> x509.CertificateSigningRequest:
    """Читает ограниченный по размеру PKCS#10 в PEM или DER."""
    if not 0 < len(csr_bytes) <= MAX_CSR_BYTES:
        raise DeviceIssuanceError("Размер CSR должен быть от 1 до 16384 байт.")
    if csr_bytes.lstrip().startswith(b"-----BEGIN "):
        return x509.load_pem_x509_csr(csr_bytes.strip())
    return x509.load_der_x509_csr(csr_bytes)


def validate_device_request(request: x509.CertificateSigningRequest) -> rsa.RSAPublicKey:
    """Проверяет владение ключом CSR, алгоритмы и границы профиля устройства."""
    public_key = request.public_key()
    if (
        not isinstance(public_key, rsa.RSAPublicKey)
        or not 2048 <= public_key.key_size <= 4096
        or public_key.public_numbers().e != 65537
    ):
        raise DeviceIssuanceError("CSR должен содержать RSA-ключ от 2048 до 4096 бит с экспонентой 65537.")
    if not isinstance(request.signature_hash_algorithm, (hashes.SHA256, hashes.SHA384, hashes.SHA512)):
        raise DeviceIssuanceError("Подпись CSR должна использовать SHA-256, SHA-384 или SHA-512.")
    if not request.is_signature_valid:
        raise DeviceIssuanceError("Подпись CSR недействительна.")

    for extension in request.extensions:
        match extension.oid:
            case ExtensionOID.BASIC_CONSTRAINTS if extension.value.ca:
                raise DeviceIssuanceError("В CSR запрошены полномочия удостоверяющего центра.")
            case ExtensionOID.KEY_USAGE if extension.value.key_cert_sign or extension.value.crl_sign:
                raise DeviceIssuanceError("В CSR запрошено право подписи сертификатов или CRL.")
            case ExtensionOID.EXTENDED_KEY_USAGE if set(extension.value) - {ExtendedKeyUsageOID.CLIENT_AUTH}:
                raise DeviceIssuanceError("В CSR запрошено расширенное назначение, отличное от ClientAuth.")
    return public_key


def _load_approved_key(csr_bytes: bytes, approved_sha256: str) -> rsa.RSAPublicKey:
    """Проверяет одобренный отпечаток, подпись запроса и ограничения ключа."""
    if not SHA256_HEX_PATTERN.fullmatch(approved_sha256):
        raise DeviceIssuanceError("Отпечаток CSR должен содержать ровно 64 шестнадцатеричных символа.")
    request = load_device_request(csr_bytes)
    digest = hashlib.sha256(request.public_bytes(serialization.Encoding.DER)).hexdigest()
    if not hmac.compare_digest(digest, approved_sha256.lower()):
        raise DeviceIssuanceError("Отпечаток CSR не совпадает с одобренным.")
    return validate_device_request(request)


def _load_signing_ca(engine: RootCAEngine, now: datetime) -> x509.Certificate:
    """Загружает действующий корневой сертификат и сверяет его с закрытым ключом."""
    certificate, private_key = engine.load_ca()
    public_key = certificate.public_key()
    if (
        not isinstance(public_key, rsa.RSAPublicKey)
        or public_key.public_numbers() != private_key.public_key().public_numbers()
        or not certificate.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca
        or not certificate.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value.key_cert_sign
        or not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc
    ):
        raise DeviceIssuanceError("Корневой сертификат, его срок или закрытый ключ не пригодны для подписи.")
    certificate.verify_directly_issued_by(certificate)
    return certificate


def _check_existing_certificate(
    certificate_pem: bytes,
    ca_certificate: x509.Certificate,
    public_key: rsa.RSAPublicKey,
    revoked_serials: set[int],
    now: datetime,
) -> None:
    """Проверяет повторно возвращаемый сертификат по ключу, издателю и реестру отзыва."""
    certificate = x509.load_pem_x509_certificate(certificate_pem)
    saved_key = certificate.public_key()
    certificate.verify_directly_issued_by(ca_certificate)
    if not isinstance(saved_key, rsa.RSAPublicKey) or saved_key.public_numbers() != public_key.public_numbers():
        raise DeviceIssuanceError("Сохранённый сертификат не соответствует ключу CSR.")
    if not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc:
        raise DeviceIssuanceError("Срок сертификата для этого CSR истёк. Подготовь и одобри новый CSR.")
    if certificate.serial_number in revoked_serials:
        raise DeviceIssuanceError("Сертификат для этого CSR отозван. Подготовь и одобри новый CSR.")


def issue_admin_device(
    csr_bytes: bytes,
    approved_sha256: str,
    ca_dir: Path,
    *,
    now: datetime | None = None,
) -> bytes:
    """Возвращает PEM для одобренного CSR и сохраняет результат в томе Root CA.

    Существующий выпуск возвращается повторно до окончания срока и до отзыва.
    Для нового ключа и сертификата оператор одобряет другой CSR.
    """
    public_key = _load_approved_key(csr_bytes, approved_sha256)
    moment = now if now is not None else datetime.now(UTC)
    engine = RootCAEngine(ca_dir)
    ca_certificate = _load_signing_ca(engine, moment)
    issuer_sha256 = ca_certificate.fingerprint(hashes.SHA256()).hex()
    digest = approved_sha256.lower()
    issuer = CertificateIssuer(engine)
    with closing(sqlite3.connect(ca_dir / "admin_device_issuance.sqlite3")) as records:
        with records:
            records.execute(REGISTRY_SCHEMA)
            records.execute("BEGIN IMMEDIATE")
            existing = records.execute(
                "SELECT certificate_pem FROM admin_device_certificates WHERE issuer_sha256 = ? AND csr_sha256 = ?",
                (issuer_sha256, digest),
            ).fetchone()
            revoked_serials = {serial for serial, _ in engine.load_revoked_serials()}
            if existing is not None:
                certificate_pem = existing[0]
                _check_existing_certificate(certificate_pem, ca_certificate, public_key, revoked_serials, moment)
                return certificate_pem

            # Верхний бит отделяет случайные номера устройств от счётчика штатных сервисов.
            serial = x509.random_serial_number() | (1 << 158)
            certificate = issuer.issue_admin_device_certificate(public_key, serial, moment)
            certificate_pem = certificate.public_bytes(serialization.Encoding.PEM)
            records.execute(
                "INSERT INTO admin_device_certificates (issuer_sha256, csr_sha256, serial, certificate_pem)"
                " VALUES (?, ?, ?, ?)",
                (issuer_sha256, digest, str(serial), certificate_pem),
            )
        return certificate_pem


def main() -> int:
    """Читает CSR из stdin, а в stdout пишет только публичный сертификат в PEM."""
    parser = argparse.ArgumentParser(description="Выпускает сертификат по одобренному оператором CSR.")
    parser.add_argument("--approved-sha256", required=True, help="Сверенный через доверенный канал SHA-256 DER CSR.")
    args = parser.parse_args()
    ca_dir = Path(os.getenv("ROOT_CA_DATA_DIR", "/data/ca"))
    try:
        certificate = issue_admin_device(sys.stdin.buffer.read(MAX_CSR_BYTES + 1), args.approved_sha256, ca_dir)
        sys.stdout.buffer.write(certificate)
    except DeviceIssuanceError as error:
        print(str(error), file=sys.stderr)
        return 1
    except (InvalidSignature, OSError, RuntimeError, UnsupportedAlgorithm, ValueError, x509.ExtensionNotFound,
            x509.DuplicateExtension, sqlite3.Error) as error:
        print(f"Выпуск отклонён. Проверь CSR, настройки Root CA и доступ к реестру ({type(error).__name__}).",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
