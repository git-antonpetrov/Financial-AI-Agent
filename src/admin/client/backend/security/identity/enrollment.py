"""Регистрирует устройство и разрешает активное удостоверение."""

import re
from datetime import UTC, datetime
from hashlib import sha256
from typing import Any
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from ...platforms import security as platform
from .policy import (
    _RENEWAL_WINDOW,
    _WORKSTATION_NAME,
    _find_trusted_root,
    _load_csr,
    _validate_renewal_issuer,
    _validate_response,
    _verify_renewed_certificate,
)
from .state import _LOCK, EnrollmentError, WindowsIdentity, _mutation_lock, _read_state, _write_state


def get_enrollment_status() -> dict[str, object]:
    """Возвращает состояние Windows и открытый запрос для продолжения регистрации."""
    info = platform.capabilities()
    if not info["supported"]:
        return {**info, "active": False, "pending": None}
    with _LOCK:
        state = _read_state()
        try:
            identity = _active_identity(state)
        except EnrollmentError:
            identity = None
        pending = state.get("pending")
        result: dict[str, object] = {"supported": True, "active": identity is not None, "pending": pending}
        if identity is not None:
            try:
                platform.keys().check_key(identity.thumbprint)
            except EnrollmentError as exc:
                return {"supported": True, "active": False, "pending": pending, "reason": str(exc)}
            renewal_due = datetime.fromisoformat(identity.expires_at) - datetime.now(UTC) <= _RENEWAL_WINDOW
            result.update(thumbprint=identity.thumbprint, expires_at=identity.expires_at, renewal_due=renewal_due)
        return result


def _create_request() -> dict[str, str]:
    """Создаёт отдельный ключ Windows и возвращает только публичные данные CSR."""
    csr = _load_csr(platform.keys().create_request(_WORKSTATION_NAME))
    return {
        "request_id": uuid4().hex,
        "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        "csr_sha256": sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest(),
    }


def prepare_request(*, replace_pending: bool = False) -> dict[str, str]:
    """Создаёт неэкспортируемый ключ Windows и возвращает открытый запрос и его SHA-256."""
    with _mutation_lock():
        state = _read_state()
        if (pending := state.get("pending")) and not replace_pending:
            return pending
        pending = _create_request()
        _write_state({**state, "pending": pending})
        return pending


def install_response(request_id: str, certificate_pem: str) -> dict[str, str]:
    """Устанавливает выданный сертификат и атомарно переключает активное удостоверение."""
    with _mutation_lock():
        state = _read_state()
        pending = state.get("pending")
        if not pending or pending.get("request_id") != request_id:
            raise EnrollmentError("Ответ не относится к открытому запросу регистрации.")
        certificate = _validate_response(certificate_pem, _load_csr(pending["csr_pem"]))
        _find_trusted_root(certificate)
        thumbprint = certificate.fingerprint(hashes.SHA1()).hex().upper()
        pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
        platform.keys().install_certificate(certificate, thumbprint)
        active = {
            "thumbprint": thumbprint,
            "expires_at": certificate.not_valid_after_utc.isoformat(),
            "certificate_pem": pem,
        }
        _write_state({"active": active})
        return {"thumbprint": thumbprint, "expires_at": active["expires_at"]}


def get_active_windows_identity() -> WindowsIdentity | None:
    """Возвращает активный сертификат с корнем проекта при наличии регистрации."""
    platform.require_windows()
    with _LOCK:
        return _active_identity(_read_state())


def _active_identity(state: dict[str, Any]) -> WindowsIdentity | None:
    """Проверяет удостоверение и отдельно восстанавливает корень для TLS сервера."""
    active = state.get("active")
    if not active:
        return None
    try:
        certificate = x509.load_pem_x509_certificate(active["certificate_pem"].encode("ascii"))
        now = datetime.now(UTC)
        thumbprint = certificate.fingerprint(hashes.SHA1()).hex().upper()
        if thumbprint != active["thumbprint"] or not certificate.not_valid_before_utc <= now < (
            certificate.not_valid_after_utc
        ):
            raise ValueError("invalid local identity")
    except (KeyError, AttributeError, TypeError, ValueError) as exc:
        raise EnrollmentError("Активный сертификат Windows недействителен. Обнови регистрацию.") from exc

    if "renewal_issuer_pem" in active:
        issuer_pin = active.get("renewal_issuer_sha256")
        server_pin = active.get("server_ca_sha256")
        if not isinstance(server_pin, str) or re.fullmatch(r"[0-9a-f]{64}", server_pin) is None:
            raise EnrollmentError("Отсутствует закреплённый отпечаток корня TLS сервера.")
        if not isinstance(issuer_pin, str) or re.fullmatch(r"[0-9a-f]{64}", issuer_pin) is None:
            raise EnrollmentError("Отсутствует закреплённый отпечаток центра продления.")
        issuer = _validate_renewal_issuer(active["renewal_issuer_pem"], issuer_pin)
        _verify_renewed_certificate(certificate, issuer)
        root = _find_trusted_root(fingerprint=server_pin)
    else:
        root = _find_trusted_root(certificate)
    return WindowsIdentity(
        thumbprint=thumbprint,
        certificate_pem=active["certificate_pem"],
        ca_pem=root.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        expires_at=certificate.not_valid_after_utc.isoformat(),
    )
