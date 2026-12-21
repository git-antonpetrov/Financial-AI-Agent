"""Проверяет сертификат клиента и доверенный корень."""

import datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.x509.oid import NameOID

from .resolver import find_certificate_file
from .windows_store import find_client_cert_in_windows_store, find_root_ca_in_windows_store, public_key_der


class CertificateMissingError(RuntimeError):
    """Выбрасывается, когда обязательный клиентский или корневой сертификат не найден."""


class WindowsCertificateStoreError(CertificateMissingError):
    """Сообщает об отсутствии сертификата в хранилище Windows."""


class CertificateValidationError(RuntimeError):
    """Сообщает об отклонении сертификата или ключа клиента."""


def _read_pem(pem: str | None, path: str | None, variable: str, filename: str) -> str | None:
    """Выбирает переданный PEM или читает файл по правилам поиска сертификатов."""
    if pem and pem.strip():
        return pem.strip()
    source = find_certificate_file(custom_path=path, env_var=variable, default_filenames=(filename,))
    if not source:
        return None
    try:
        return Path(source).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError) as exc:
        raise CertificateMissingError(f"Не удалось прочитать файл сертификата {filename}.") from exc


def _client_pem(path: str | None, pem: str | None, expected_key: Any | None) -> str:
    """Ищет удостоверение клиента в файле, затем в личном хранилище."""
    value = _read_pem(pem, path, "ADMIN_CLIENT_CERT_PATH", "admin_client.crt")
    if value is not None:
        return value
    found = find_client_cert_in_windows_store(expected_public_key=expected_key)
    if not found:
        raise WindowsCertificateStoreError(
            "Не найден admin_client.crt. Проверь сертификат администратора в разделе «Личные» в certmgr.msc."
        )
    return found[0]


def _root_pem(cert: x509.Certificate, path: str | None, pem: str | None) -> str:
    """Ищет доверенный корень для издателя клиентского сертификата."""
    value = _read_pem(pem, path, "CA_CERT_PATH", "ca.crt")
    if value is not None:
        return value
    names = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    found = find_root_ca_in_windows_store(expected_issuer_cn=str(names[0].value) if names else None)
    if not found:
        raise WindowsCertificateStoreError(
            "Не найден ca.crt. Проверь раздел «Доверенные корневые центры сертификации» в certmgr.msc."
        )
    return found[0]


def _validate_client(pem: str) -> x509.Certificate:
    """Разбирает сертификат и отклоняет самоподписанное или недействующее удостоверение."""
    try:
        cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    except ValueError as exc:
        raise CertificateValidationError("Некорректный клиентский сертификат X.509.") from exc
    now = datetime.datetime.now(datetime.UTC)
    if now < cert.not_valid_before_utc:
        raise CertificateValidationError("Срок действия клиентского сертификата ещё не наступил.")
    if now > cert.not_valid_after_utc:
        raise CertificateValidationError("Срок действия клиентского сертификата истёк.")
    if cert.issuer == cert.subject:
        raise CertificateValidationError("Самоподписанный клиентский сертификат запрещён.")
    return cert


def resolve_and_validate_client_certificate(
    cert_path: str | None = None,
    cert_pem: str | None = None,
    ca_cert_path: str | None = None,
    ca_cert_pem: str | None = None,
    expected_public_key: Any | None = None,
) -> tuple[str, x509.Certificate]:
    """Проверяет прямую выдачу сертификата доверенным корнем и совпадение с ключом устройства."""
    pem = _client_pem(cert_path, cert_pem, expected_public_key)
    cert = _validate_client(pem)
    root_pem = _root_pem(cert, ca_cert_path, ca_cert_pem)
    try:
        root = x509.load_pem_x509_certificate(root_pem.encode("utf-8"))
        cert.verify_directly_issued_by(root)
    except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError) as exc:
        raise CertificateValidationError("Не удалось подтвердить выдачу сертификата доверенным центром.") from exc
    if expected_public_key is not None:
        try:
            matched = public_key_der(cert.public_key()) == public_key_der(expected_public_key)
        except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
            raise CertificateValidationError("Некорректный открытый ключ устройства.") from exc
        if not matched:
            raise CertificateValidationError("Открытый ключ сертификата не совпадает с ключом устройства.")
    return pem, cert
