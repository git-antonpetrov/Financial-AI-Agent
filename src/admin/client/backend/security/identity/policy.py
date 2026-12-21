"""Проверяет доверенные центры и профиль удостоверения."""

from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID

from ...platforms import security as platform
from .state import EnrollmentError

_ROOT_NAME = "Financial AI Agent Root Authority"
_RENEWAL_CA_NAME = "Financial AI Agent Admin Device Renewal Authority"
_WORKSTATION_NAME = "superadmin-workstation"
_WORKSTATION_ROLE = "admin_operator"
_WORKSTATION_SUBJECT = x509.Name(
    [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Financial AI Agent Platform"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, _WORKSTATION_ROLE),
        x509.NameAttribute(NameOID.COMMON_NAME, _WORKSTATION_NAME),
    ]
)
_MAX_PEM_BYTES = 32 * 1024
_RENEWAL_WINDOW = timedelta(days=15)
_RENEWAL_PROOF_PREFIX = b"FIAA-ADMIN-DEVICE-RENEWAL-V1\n"
_RENEWAL_LEAF_EXTENSIONS = frozenset(
    {
        ExtensionOID.BASIC_CONSTRAINTS,
        ExtensionOID.KEY_USAGE,
        ExtensionOID.EXTENDED_KEY_USAGE,
        ExtensionOID.SUBJECT_KEY_IDENTIFIER,
        ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
    }
)


def _load_csr(pem: str) -> x509.CertificateSigningRequest:
    """Проверяет формат, размер и подпись локально созданного запроса."""
    if len(pem) > _MAX_PEM_BYTES:
        raise EnrollmentError("Запрос сертификата превышает допустимый размер.")
    try:
        csr = x509.load_pem_x509_csr(pem.encode("ascii"))
        if csr.is_signature_valid:
            return csr
    except (ValueError, UnsupportedAlgorithm):
        pass
    raise EnrollmentError("Запрос сертификата Windows не прошёл проверку подписи.")


def _find_trusted_root(
    certificate: x509.Certificate | None = None,
    *,
    fingerprint: str | None = None,
) -> x509.Certificate:
    """Находит корень проекта Windows по подписи первичного сертификата или закреплённому SHA-256."""
    now = datetime.now(UTC)
    try:
        roots = platform.certificate_store().trusted_roots()
    except OSError as exc:
        raise EnrollmentError("Не удалось открыть доверенные корневые центры Windows.") from exc
    for encoded, encoding, trust in roots:
        if encoding != "x509_asn" or (trust is not True and ExtendedKeyUsageOID.SERVER_AUTH.dotted_string not in trust):
            continue
        try:
            root = x509.load_der_x509_certificate(encoded)
            if root.subject != root.issuer:
                continue
            if fingerprint is not None and root.fingerprint(hashes.SHA256()).hex() != fingerprint:
                continue
            names = root.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if len(names) != 1 or names[0].value != _ROOT_NAME:
                continue
            if not root.not_valid_before_utc <= now < root.not_valid_after_utc:
                continue
            if not root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                continue
            root.verify_directly_issued_by(root)
            if certificate is not None:
                certificate.verify_directly_issued_by(root)
            return root
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound):
            continue
    raise EnrollmentError("Цепочка сертификата не соответствует доверенному центру Financial AI Agent в Windows.")


def _validate_response(pem: str, csr: x509.CertificateSigningRequest) -> x509.Certificate:
    """Проверяет срок, профиль и соответствие сертификата ключу утверждённого запроса."""
    if len(pem) > _MAX_PEM_BYTES:
        raise EnrollmentError("Сертификат превышает допустимый размер.")
    try:
        certificates = x509.load_pem_x509_certificates(pem.encode("ascii"))
        (certificate,) = certificates
        now = datetime.now(UTC)
        if (
            certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            != [x509.NameAttribute(NameOID.COMMON_NAME, _WORKSTATION_NAME)]
            or certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
            != [x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, _WORKSTATION_ROLE)]
            or not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc
            or certificate.public_key() != csr.public_key()
            or certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or list(certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
            != [ExtendedKeyUsageOID.CLIENT_AUTH]
        ):
            raise ValueError("wrong workstation profile")
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        if not usage.digital_signature or usage.key_cert_sign or usage.crl_sign:
            raise ValueError("wrong workstation key usage")
    except (ValueError, TypeError, UnsupportedAlgorithm, x509.ExtensionNotFound) as exc:
        raise EnrollmentError("Сертификат не соответствует текущему запросу или профилю администратора.") from exc
    return certificate


def _validate_renewal_issuer(pem: str, fingerprint: str | None) -> x509.Certificate:
    """Проверяет полномочия отдельного CA продления, полученного через подтверждённый TLS."""
    try:
        if not isinstance(pem, str) or len(pem) > _MAX_PEM_BYTES:
            raise ValueError("invalid CA response")
        (issuer,) = x509.load_pem_x509_certificates(pem.encode("ascii"))
        expected_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, _RENEWAL_CA_NAME)])
        now = datetime.now(UTC)
        constraints = issuer.extensions.get_extension_for_class(x509.BasicConstraints)
        usage = issuer.extensions.get_extension_for_class(x509.KeyUsage)
        eku = issuer.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        key = issuer.public_key()
        if (
            issuer.subject != expected_name
            or issuer.issuer != expected_name
            or not issuer.not_valid_before_utc <= now < issuer.not_valid_after_utc
            or constraints.value != x509.BasicConstraints(ca=True, path_length=0)
            or not constraints.critical
            or not usage.critical
            or usage.value != x509.KeyUsage(False, False, False, False, False, True, True, False, False)
            or not eku.critical
            or list(eku.value) != [ExtendedKeyUsageOID.CLIENT_AUTH]
            or not isinstance(key, rsa.RSAPublicKey)
            or key.key_size != 3072
            or key.public_numbers().e != 65537
            or (fingerprint is not None and issuer.fingerprint(hashes.SHA256()).hex() != fingerprint)
        ):
            raise ValueError("invalid CA profile")
        issuer.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound) as exc:
        raise EnrollmentError("Сервер вернул недоверенный центр продления сертификата.") from exc
    return issuer


def _verify_renewed_certificate(certificate: x509.Certificate, issuer: x509.Certificate) -> None:
    """Проверяет профиль, сроки и подпись сертификата из отдельного центра продления."""
    try:
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage)
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
        eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        key = certificate.public_key()
        now = datetime.now(UTC)
        if (
            certificate.subject != _WORKSTATION_SUBJECT
            or constraints.value.ca
            or not constraints.critical
            or not usage.critical
            or usage.value != x509.KeyUsage(True, False, False, False, False, False, False, False, False)
            or list(eku) != [ExtendedKeyUsageOID.CLIENT_AUTH]
            or not isinstance(key, rsa.RSAPublicKey)
            or not 2048 <= key.key_size <= 4096
            or key.public_numbers().e != 65537
            or certificate.serial_number.bit_length() != 159
            or {ext.oid for ext in certificate.extensions} != _RENEWAL_LEAF_EXTENSIONS
            or not issuer.not_valid_before_utc <= certificate.not_valid_before_utc <= now
            or not now < certificate.not_valid_after_utc <= issuer.not_valid_after_utc
            or certificate.not_valid_after_utc - certificate.not_valid_before_utc > timedelta(days=90, minutes=5)
        ):
            raise ValueError("invalid renewed certificate profile")
        certificate.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound) as exc:
        raise EnrollmentError("Сертификат продления не соответствует доверенному профилю администратора.") from exc
