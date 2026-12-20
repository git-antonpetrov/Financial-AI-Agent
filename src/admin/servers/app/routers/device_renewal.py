"""Продлевает удостоверение Windows через изолированный сервис подписи."""

import asyncio
import base64
import hmac
import json
import os
import re
import socket
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from src.admin.servers.app import security
from src.admin.servers.shared.security.mtls import verify_client_certificate_revocation


router = APIRouter()

_RENEWAL_CA_CN = "Financial AI Agent Admin Device Renewal Authority"
_RENEWAL_CA_PATH = "/run/admin-device-renewal-ca/ca.crt"
_SOCKET_PATH = "/run/admin-device-renewal/issuer.sock"
_TIMEOUT_SECONDS = 5.0
_MAX_FRAME_BYTES = 64 * 1024
_MAX_CSR_BYTES = 16 * 1024
_MAX_CERT_BASE64_BYTES = 12 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")
_CERTIFICATE_ERRORS = (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound)
_WORKSTATION_SUBJECT = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Financial AI Agent Platform"),
    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "admin_operator"),
    x509.NameAttribute(NameOID.COMMON_NAME, "superadmin-workstation"),
])
_WORKSTATION_EXTENSIONS = frozenset({
    ExtensionOID.BASIC_CONSTRAINTS,
    ExtensionOID.KEY_USAGE,
    ExtensionOID.EXTENDED_KEY_USAGE,
    ExtensionOID.SUBJECT_KEY_IDENTIFIER,
    ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
})
_SIGNER_ERRORS = {
    "invalid": (status.HTTP_422_UNPROCESSABLE_CONTENT, "Подпись или запрос продления сертификата недействительны"),
    "outside_window": (status.HTTP_409_CONFLICT, "Срок автоматического продления сертификата ещё не наступил"),
    "conflict": (status.HTTP_409_CONFLICT, "Для этого сертификата уже принят другой запрос продления"),
}


class DeviceRenewalRequest(BaseModel):
    """Определяет подписанный запрос на продление без переданного клиентом сертификата."""

    model_config = ConfigDict(extra="forbid")

    csr_pem: str = Field(min_length=1, max_length=_MAX_CSR_BYTES)
    proof: str = Field(min_length=1, max_length=1024)


class DeviceRenewalResponse(BaseModel):
    """Передаёт сертификат нового ключа и публичный ЦС продления."""

    certificate_pem: str = Field(min_length=1, max_length=_MAX_CERT_BASE64_BYTES)
    issuer_pem: str = Field(min_length=1, max_length=_MAX_CERT_BASE64_BYTES)


def _is_current(cert: x509.Certificate, now: datetime) -> bool:
    """Проверяет срок действия сертификата по UTC."""
    return cert.not_valid_before_utc <= now < cert.not_valid_after_utc


def _has_workstation_profile(cert: x509.Certificate, now: datetime) -> bool:
    """Отличает удостоверение Windows от остальных выданных клиентских сертификатов."""
    public_key = cert.public_key()
    if (
        cert.subject != _WORKSTATION_SUBJECT
        or not _is_current(cert, now)
        or not isinstance(public_key, rsa.RSAPublicKey)
        or not 2048 <= public_key.key_size <= 4096
        or public_key.public_numbers().e != 65537
        or frozenset(extension.oid for extension in cert.extensions) != _WORKSTATION_EXTENSIONS
    ):
        return False
    basic = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
    extended = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    return (
        basic.critical and not basic.value.ca
        and usage.critical and usage.value.digital_signature
        and not any((usage.value.content_commitment, usage.value.key_encipherment,
                     usage.value.data_encipherment, usage.value.key_agreement,
                     usage.value.key_cert_sign, usage.value.crl_sign))
        and list(extended.value) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    )


def _verify_direct_issuance(cert: x509.Certificate, issuer: x509.Certificate, now: datetime) -> None:
    """Проверяет срок действия, DN издателя и подпись непосредственного ЦС."""
    if not _is_current(issuer, now) or not _has_workstation_profile(cert, now):
        raise ValueError("Недействительный профиль рабочего места или ЦС")
    cert.verify_directly_issued_by(issuer)


def _renewal_ca(now: datetime) -> x509.Certificate:
    """Читает и проверяет публичный ЦС из выделенного тома продления."""
    path = Path(os.getenv("ADMIN_DEVICE_RENEWAL_CA_PATH", _RENEWAL_CA_PATH))
    issuer, = x509.load_pem_x509_certificates(path.read_bytes())
    basic = issuer.extensions.get_extension_for_class(x509.BasicConstraints)
    usage = issuer.extensions.get_extension_for_class(x509.KeyUsage)
    extended = issuer.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    common_names = issuer.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if (
        [attribute.value for attribute in common_names] != [_RENEWAL_CA_CN]
        or not _is_current(issuer, now)
        or not basic.critical or not basic.value.ca or basic.value.path_length != 0
        or not usage.critical or not usage.value.key_cert_sign or not usage.value.crl_sign
        or list(extended.value) != [ExtendedKeyUsageOID.CLIENT_AUTH]
    ):
        raise ValueError("ЦС продления имеет неверный профиль")
    issuer.verify_directly_issued_by(issuer)
    return issuer


def _caddy_certificate(request: Request, identity: dict[str, Any]) -> x509.Certificate:
    """Связывает исходный DER клиентского TLS с отпечатком и серийным номером Caddy."""
    raw = request.headers.get("x-client-cert-der", "")
    fingerprint = str(identity.get("fingerprint") or "").lower()
    if (
        not identity.get("verified") or identity.get("raw_verify_status") != "SUCCESS"
        or not 0 < len(raw) <= _MAX_CERT_BASE64_BYTES or not _SHA256.fullmatch(fingerprint)
    ):
        raise ValueError("Метаданные клиентского TLS не подтверждены")

    der = base64.b64decode(raw, validate=True)
    cert = x509.load_der_x509_certificate(der)
    if (
        cert.serial_number <= 0
        or identity.get("serial") != str(cert.serial_number)
        or not hmac.compare_digest(cert.fingerprint(hashes.SHA256()).hex(), fingerprint)
        or cert.public_bytes(serialization.Encoding.DER) != der
    ):
        raise ValueError("Метаданные клиентского TLS не соответствуют сертификату")
    return cert


def _verify_revocation(cert: x509.Certificate) -> None:
    """Проверяет подписанный CRL и Redis по идентификаторам, вычисленным из самого DER."""
    verify_client_certificate_revocation({
        "verified": True,
        "serial": str(cert.serial_number),
        "fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
    }, strict=True)


def get_rag_workstation_issuer(
    request: Request,
    explicit_certificate: str | None,
    identity: dict[str, Any],
) -> x509.Certificate | None:
    """Выбирает ЦС продления лишь для точного удостоверения, предъявленного в Caddy и X-Cert."""
    if not security.settings.REQUIRE_MTLS or not explicit_certificate:
        return None
    if security.extract_cn_from_subject(identity.get("issuer")) != _RENEWAL_CA_CN:
        return None
    try:
        cert = _caddy_certificate(request, identity)
        if (
            len(explicit_certificate) > _MAX_CERT_BASE64_BYTES
            or base64.b64decode(explicit_certificate, validate=True) != cert.public_bytes(serialization.Encoding.DER)
        ):
            raise ValueError("X-Cert не совпадает с сертификатом TLS")
        now = datetime.now(UTC)
        issuer = _renewal_ca(now)
        _verify_direct_issuance(cert, issuer, now)
    except _CERTIFICATE_ERRORS + (OSError,) as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Сертификат рабочего места не подтверждён") from exc
    _verify_revocation(cert)
    return issuer


def _signer_exchange(certificate_der: str, candidate: DeviceRenewalRequest) -> DeviceRenewalResponse:
    """Обменивается одним ограниченным NDJSON-сообщением по локальному Unix-сокету."""
    message = {"certificate_der": certificate_der, "csr_pem": candidate.csr_pem, "proof": candidate.proof}
    frame = json.dumps(message, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"
    if len(frame) > _MAX_FRAME_BYTES:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Запрос продления превышает допустимый размер")
    socket_path = os.getenv("ADMIN_DEVICE_RENEWAL_SOCKET", _SOCKET_PATH)
    deadline = time.monotonic() + _TIMEOUT_SECONDS
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(_TIMEOUT_SECONDS)
            connection.connect(socket_path)
            connection.settimeout(max(0.001, deadline - time.monotonic()))
            connection.sendall(frame)
            reply = bytearray()
            while b"\n" not in reply:
                available = _MAX_FRAME_BYTES - len(reply)
                remaining = deadline - time.monotonic()
                if available <= 0 or remaining <= 0:
                    raise ValueError("Неполный ответ сервиса подписи")
                connection.settimeout(remaining)
                chunk = connection.recv(min(4096, available))
                if not chunk:
                    raise ValueError("Неполный ответ сервиса подписи")
                reply.extend(chunk)
        if reply.count(b"\n") != 1 or not reply.endswith(b"\n"):
            raise ValueError("Некорректный формат ответа сервиса подписи")
        result = json.loads(reply)
        if not isinstance(result, dict):
            raise ValueError("Некорректный тип ответа сервиса подписи")
        if error := result.get("error"):
            code, detail = _SIGNER_ERRORS.get(error, (503, "Сервис продления сертификата недоступен"))
            raise HTTPException(code, detail)
        return DeviceRenewalResponse.model_validate(result)
    except (OSError, AttributeError, TypeError, ValueError) as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Сервис продления сертификата недоступен") from exc


async def _read_candidate(request: Request) -> DeviceRenewalRequest:
    """Ограничивает размер HTTP-тела до разбора JSON и не возвращает данные ошибки валидации."""
    content = bytearray()
    async for chunk in request.stream():
        if len(content) + len(chunk) > _MAX_FRAME_BYTES:
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Запрос продления превышает допустимый размер")
        content.extend(chunk)
    try:
        return DeviceRenewalRequest.model_validate_json(content)
    except ValidationError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Некорректный запрос продления сертификата") from exc


def _verify_predecessor(request: Request, issuer: x509.Certificate, now: datetime) -> x509.Certificate:
    """Требует Caddy mTLS, точный профиль старого удостоверения и отрицательный результат проверки отзыва."""
    if not security.settings.REQUIRE_MTLS:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Продление требует включённого mTLS")
    identity = security.verify_mtls_client_certificate(request)
    try:
        cert = _caddy_certificate(request, identity)
        if cert.issuer != issuer.subject:
            issuer = security.get_trusted_root_ca()
            if issuer is None:
                raise ValueError("Корневой ЦС платформы недоступен")
        _verify_direct_issuance(cert, issuer, now)
    except _CERTIFICATE_ERRORS as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Сертификат рабочего места не подтверждён") from exc
    _verify_revocation(cert)
    return cert


def _verify_successor(
    result: DeviceRenewalResponse,
    candidate: DeviceRenewalRequest,
    predecessor: x509.Certificate,
    pinned_issuer: x509.Certificate,
) -> None:
    """Проверяет, что подписант выдал действующий сертификат нового ключа и согласованного ЦС."""
    try:
        issued, = x509.load_pem_x509_certificates(result.certificate_pem.encode("ascii"))
        actual_issuer, = x509.load_pem_x509_certificates(result.issuer_pem.encode("ascii"))
        csr = x509.load_pem_x509_csr(candidate.csr_pem.encode("ascii"))
        now = datetime.now(UTC)
        _verify_direct_issuance(issued, pinned_issuer, now)
        if (
            actual_issuer != pinned_issuer
            or not csr.is_signature_valid
            or issued.public_key() != csr.public_key()
            or issued.public_key() == predecessor.public_key()
            or issued.not_valid_after_utc <= predecessor.not_valid_after_utc
            or issued.not_valid_after_utc > min(pinned_issuer.not_valid_after_utc, now + timedelta(days=90))
        ):
            raise ValueError("Ответ не соответствует запросу рабочего места")
    except _CERTIFICATE_ERRORS as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Некорректный ответ сервиса продления") from exc
    _verify_revocation(issued)


@router.post("/api/auth/device-certificate/renew", response_model=DeviceRenewalResponse)
async def renew_admin_device_certificate(
    request: Request,
    response: Response,
    current_user: Annotated[security.CurrentUser, Depends(security.get_current_admin)],
) -> DeviceRenewalResponse:
    """Продлевает удостоверение Windows для администратора, вошедшего с TOTP и действующим mTLS."""
    if current_user.role != security.Role.SUPERADMIN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Продление доступно администратору")
    if not current_user.totp_verified:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "device_renewal_relogin_required")
    now = datetime.now(UTC)
    try:
        issuer = _renewal_ca(now)
    except _CERTIFICATE_ERRORS + (OSError,) as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Сервис продления сертификата недоступен") from exc
    predecessor = _verify_predecessor(request, issuer, now)
    issuer_allowlist = security.settings.ALLOWED_MTLS_ISSUERS
    issuer_names = {_RENEWAL_CA_CN, issuer.subject.rfc4514_string()}
    if issuer_allowlist and issuer_names.isdisjoint(issuer_allowlist):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "ЦС продления не входит в ALLOWED_MTLS_ISSUERS")

    candidate = await _read_candidate(request)
    result = await asyncio.to_thread(_signer_exchange, request.headers["x-client-cert-der"], candidate)
    _verify_revocation(predecessor)
    _verify_successor(result, candidate, predecessor, issuer)
    response.headers["Cache-Control"] = "no-store"
    return result
