"""Продлевает действующий сертификат устройства."""

import sys
from collections.abc import Callable
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from .enrollment import _active_identity, _create_request
from .policy import (
    _RENEWAL_PROOF_PREFIX,
    _RENEWAL_WINDOW,
    _find_trusted_root,
    _load_csr,
    _validate_renewal_issuer,
    _validate_response,
    _verify_renewed_certificate,
)
from .state import EnrollmentError, WindowsIdentity, _mutation_lock, _read_state, _write_state
from .windows_keys import _run_windows_tool, _store_key_operation, sign_with_windows_identity


def _link_renewed_certificate(certificate: x509.Certificate, thumbprint: str) -> None:
    """Связывает проверенный открытый сертификат с существующим неэкспортируемым ключом CNG."""
    try:
        _store_key_operation(thumbprint)
        return
    except EnrollmentError:
        pass
    message = "Windows не смогла связать продлённый сертификат с новым ключом."
    try:
        with TemporaryDirectory() as temp:
            path = Path(temp) / "workstation.cer"
            path.write_bytes(certificate.public_bytes(serialization.Encoding.DER))
            _run_windows_tool("certutil.exe", ["-user", "-f", "-addstore", "My", str(path)], message)
            _run_windows_tool("certutil.exe", ["-user", "-repairstore", "My", thumbprint], message)
    except OSError as exc:
        raise EnrollmentError(message) from exc
    _store_key_operation(thumbprint)


def renew_windows_identity(
    issue: Callable[[WindowsIdentity, str, str], tuple[str, str]],
) -> dict[str, str]:
    """Продлевает действующее удостоверение через закреплённый TLS-канал и сохраняет CSR для повторов."""
    if sys.platform != "win32":
        return {"status": "not_due"}
    with _mutation_lock():
        state = _read_state()
        identity = _active_identity(state)
        if identity is None or datetime.fromisoformat(identity.expires_at) - datetime.now(UTC) > _RENEWAL_WINDOW:
            return {"status": "not_due"}
        previous = x509.load_pem_x509_certificate(identity.certificate_pem.encode("ascii"))
        previous_pin = previous.fingerprint(hashes.SHA256()).hex()
        pending = state.get("renewal")
        if not pending or pending.get("previous_sha256") != previous_pin:
            _store_key_operation(identity.thumbprint)
            pending = {**_create_request(), "previous_sha256": previous_pin}
            _write_state({**state, "renewal": pending})
        issuer_pin = state["active"].get("renewal_issuer_sha256")

    csr_pem = pending.get("csr_pem")
    if not isinstance(csr_pem, str):
        raise EnrollmentError("Сохранённый запрос продления недействителен.")
    csr = _load_csr(csr_pem)
    csr_pin = sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest()
    if csr_pin != pending.get("csr_sha256") or csr.public_key() == previous.public_key():
        raise EnrollmentError("Сохранённый запрос продления недействителен.")
    message = _RENEWAL_PROOF_PREFIX + f"{previous_pin}\n{csr_pin}".encode("ascii")
    certificate_pem, issuer_pem = issue(identity, csr_pem, sign_with_windows_identity(identity, message))
    issuer = _validate_renewal_issuer(issuer_pem, issuer_pin)
    certificate = _validate_response(certificate_pem, csr)
    _verify_renewed_certificate(certificate, issuer)
    if certificate.not_valid_after_utc <= previous.not_valid_after_utc:
        raise EnrollmentError("Сервер вернул сертификат без продления срока действия.")
    return _activate_renewed_certificate(identity, pending, certificate, issuer)


def _activate_renewed_certificate(
    identity: WindowsIdentity,
    pending: dict[str, str],
    certificate: x509.Certificate,
    issuer: x509.Certificate,
) -> dict[str, str]:
    """Активирует продление после сохранения того же CSR, сохраняя прежний сертификат при сбое."""
    thumbprint = certificate.fingerprint(hashes.SHA1()).hex().upper()
    expiry = certificate.not_valid_after_utc.isoformat()
    result = {"status": "renewed", "thumbprint": thumbprint, "expires_at": expiry}
    with _mutation_lock():
        state = _read_state()
        active = state.get("active") or {}
        if active.get("thumbprint") == thumbprint:
            return result
        if active.get("thumbprint") != identity.thumbprint or state.get("renewal") != pending:
            raise EnrollmentError("Локальная регистрация изменилась во время продления.")
        root = x509.load_pem_x509_certificate(identity.ca_pem.encode("ascii"))
        server_ca_sha256 = root.fingerprint(hashes.SHA256()).hex()
        _find_trusted_root(fingerprint=server_ca_sha256)
        _link_renewed_certificate(certificate, thumbprint)
        state["active"] = {
            "thumbprint": thumbprint,
            "expires_at": expiry,
            "certificate_pem": certificate.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            "server_ca_sha256": server_ca_sha256,
            "renewal_issuer_pem": issuer.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            "renewal_issuer_sha256": issuer.fingerprint(hashes.SHA256()).hex(),
        }
        del state["renewal"]
        _write_state(state)
    return result
