"""Проверяет продление от действующего ключа Windows до выпуска и повторной установки."""

import base64
import json
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from src.admin.client.backend.platforms import security as platform
from src.admin.client.backend.platforms.windows import certificate_store
from src.admin.client.backend.platforms.windows import keys as windows_keys
from src.admin.client.backend.remote.errors import SessionExpiredError
from src.admin.client.backend.remote.session import RemoteAdminClient
from src.admin.client.backend.security.identity import enrollment, renewal
from src.admin.client.backend.security.identity import state as storage
from src.pki.core.cert_issuer import sign_admin_device_certificate
from src.pki.renew_admin_device import RenewalIssuer


def _pem(value: x509.Certificate | x509.CertificateSigningRequest) -> str:
    """Возвращает открытый сертификат или запрос в PEM."""
    return value.public_bytes(serialization.Encoding.PEM).decode("ascii")


@pytest.fixture
def profile(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> tuple[
    rsa.RSAPrivateKey,
    x509.Certificate,
    rsa.RSAPrivateKey,
    x509.Certificate,
    RenewalIssuer,
]:
    """Создаёт изолированный профиль Windows, доверенный корень и действующий сертификат."""
    now = datetime.now(UTC)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Financial AI Agent Root Authority")])
    root = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=180))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .sign(root_key, hashes.SHA256())
    )
    old_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    old_cert = sign_admin_device_certificate(
        old_key.public_key(),
        x509.random_serial_number() | (1 << 158),
        now - timedelta(days=82),
        root,
        root_key,
    )
    root_path = tmp_path / "project-ca.crt"
    root_path.write_text(_pem(root), encoding="ascii")
    issuer_dir = tmp_path / "issuer"
    issuer_dir.mkdir()
    issuer = RenewalIssuer(issuer_dir, tmp_path / "renewal-ca.crt", root_path)
    monkeypatch.setattr(windows_keys, "check_key", lambda thumbprint: None)
    monkeypatch.setattr(platform, "is_windows", lambda: True)
    monkeypatch.setattr(platform, "capabilities", lambda: {"supported": True})
    for module in (enrollment, renewal):
        monkeypatch.setattr(module, "_mutation_lock", nullcontext)
    monkeypatch.setattr(storage, "_state_path", lambda: tmp_path / "state.json")
    monkeypatch.setattr(
        certificate_store.ssl,
        "enum_certificates",
        lambda _: [
            (root.public_bytes(serialization.Encoding.DER), "x509_asn", True),
        ],
        raising=False,
    )
    storage._write_state(
        {
            "active": {
                "thumbprint": old_cert.fingerprint(hashes.SHA1()).hex().upper(),
                "certificate_pem": _pem(old_cert),
                "expires_at": old_cert.not_valid_after_utc.isoformat(),
            }
        }
    )
    return root_key, root, old_key, old_cert, issuer


def test_renewal_reuses_csr_after_lost_response_and_keeps_server_root(
    monkeypatch: pytest.MonkeyPatch,
    profile: tuple,
) -> None:
    """Сохраняет параллельную регистрацию и прежний CSR продления после сетевого сбоя."""
    _, root, old_key, old_cert, issuer = profile
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = x509.CertificateSigningRequestBuilder().subject_name(old_cert.subject).sign(key, hashes.SHA256())
    pending = {
        "request_id": "test",
        "csr_pem": _pem(csr),
        "csr_sha256": sha256(
            csr.public_bytes(serialization.Encoding.DER),
        ).hexdigest(),
    }
    recovery_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    recovery_csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(old_cert.subject)
        .sign(
            recovery_key,
            hashes.SHA256(),
        )
    )
    recovery_request = {
        "request_id": "recover",
        "csr_pem": _pem(recovery_csr),
        "csr_sha256": sha256(
            recovery_csr.public_bytes(serialization.Encoding.DER),
        ).hexdigest(),
    }
    generate = Mock(side_effect=[pending, recovery_request])
    monkeypatch.setattr(renewal, "_create_request", generate)
    monkeypatch.setattr(enrollment, "_create_request", generate)
    linked = Mock()
    monkeypatch.setattr(windows_keys, "link_renewed_certificate", linked)

    def key_operation(thumbprint: str, message: bytes | None = None) -> bytes:
        """Подписывает доказательство тестовым ключом прежнего удостоверения."""
        assert thumbprint == old_cert.fingerprint(hashes.SHA1()).hex().upper()
        if message is None:
            return b""
        return base64.b64encode(
            old_key.sign(
                message,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH),
                hashes.SHA256(),
            )
        )

    monkeypatch.setattr(windows_keys, "_store_key_operation", key_operation)
    replies = []

    def send(identity: enrollment.WindowsIdentity, csr_pem: str, proof: str) -> tuple[str, str]:
        """Теряет первый ответ и начинает офлайн-восстановление до завершения второго запроса."""
        assert identity.ca_pem == _pem(root)
        assert csr_pem == _pem(csr)
        response = issuer.renew(
            old_cert.public_bytes(serialization.Encoding.DER),
            csr_pem.encode("ascii"),
            base64.b64decode(proof, validate=True),
        )
        replies.append(response)
        if len(replies) == 1:
            raise requests.Timeout("test network loss")
        assert enrollment.prepare_request() == recovery_request
        return response["certificate_pem"], response["issuer_pem"]

    assert enrollment.get_enrollment_status()["renewal_due"] is True
    with pytest.raises(requests.Timeout):
        renewal.renew_windows_identity(send)
    assert enrollment.get_active_windows_identity().certificate_pem == _pem(old_cert)
    assert storage._read_state()["renewal"]["csr_pem"] == _pem(csr)
    linked.assert_not_called()
    generate.assert_called_once()

    assert renewal.renew_windows_identity(send)["status"] == "renewed"
    assert replies[0] == replies[1]
    assert generate.call_count == 2
    assert enrollment.get_enrollment_status()["pending"] == recovery_request
    assert "renewal" not in storage._read_state()
    linked.assert_called_once()
    current = enrollment.get_active_windows_identity()
    assert current is not None and current.ca_pem == _pem(root)
    assert current.certificate_pem == replies[0]["certificate_pem"]
    assert renewal.renew_windows_identity(Mock(side_effect=AssertionError)) == {"status": "not_due"}

    state = storage._read_state()
    state["active"]["renewal_issuer_sha256"] = "a" * 64
    storage._write_state(state)
    with pytest.raises(enrollment.EnrollmentError, match="центр продления"):
        enrollment.get_active_windows_identity()


def test_expired_certificate_returns_to_offline_enrollment(
    profile: tuple,
) -> None:
    """Отключает автоматический выпуск после окончания исходного удостоверения."""
    root_key, root, old_key, _, _ = profile
    cert = sign_admin_device_certificate(
        old_key.public_key(),
        x509.random_serial_number() | (1 << 158),
        datetime.now(UTC) - timedelta(days=91),
        root,
        root_key,
    )
    storage._write_state(
        {
            "active": {
                "thumbprint": cert.fingerprint(hashes.SHA1()).hex().upper(),
                "certificate_pem": _pem(cert),
            }
        }
    )
    assert enrollment.get_enrollment_status() == {"supported": True, "active": False, "pending": None}
    issue = Mock()
    with pytest.raises(enrollment.EnrollmentError, match="недействителен"):
        renewal.renew_windows_identity(issue)
    issue.assert_not_called()


def test_remote_renewal_uses_authenticated_origin_and_fixed_native_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    """Сохраняет сервер и сертификат при ротации JWT, принимая ответ только через Schannel."""
    client = RemoteAdminClient()
    origin = "https://admin.example.test"
    client._authenticated_server_url = origin
    client.access_token = "initial"
    client.refresh_token = "initial-refresh"
    client.set_server_url("https://other.example.test")
    identity = enrollment.WindowsIdentity("A" * 40, "test-leaf", "test-root", "")
    body = {"csr_pem": "test-CSR", "proof": "test-proof"}
    calls = []

    def transmit(request: requests.PreparedRequest, selected: enrollment.WindowsIdentity, timeout: float):
        """Возвращает ответы штатного удалённого обновления токена и сертификата."""
        assert selected is identity
        calls.append(request)
        response = requests.Response()
        if request.url == f"{origin}/api/auth/refresh":
            assert json.loads(request.body) == {"refresh_token": "initial-refresh"}
            response.status_code = 200
            response._content = b'{"access_token":"refreshed","refresh_token":"new-refresh"}'
        else:
            assert request.url == f"{origin}/api/auth/device-certificate/renew"
            assert json.loads(request.body) == body
            if request.headers["Authorization"] == "Bearer initial":
                response.status_code = 401
            else:
                assert request.headers["Authorization"] == "Bearer refreshed"
                response.status_code = 200
                response._content = b'{"certificate_pem":"renewed","issuer_pem":"issuer"}'
        return response

    monkeypatch.setattr(platform, "send", transmit)
    assert client.renew_device_certificate(identity, **body) == ("renewed", "issuer")
    assert len(calls) == 3 and client.refresh_token == "new-refresh"


def test_non_totp_session_has_actionable_renewal_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Требует повторный вход по коду старой сессии и сохраняет остальные возможности этой сессии."""
    client = RemoteAdminClient("https://admin.example.test")
    client._authenticated_server_url = client.server_url
    client.access_token = "initial"
    identity = enrollment.WindowsIdentity("A" * 40, "test-leaf", "test-root", "")
    rejected = requests.Response()
    rejected.status_code = 403
    rejected._content = b'{"detail":"device_renewal_relogin_required"}'
    monkeypatch.setattr(platform, "send", lambda *_args: rejected)
    with pytest.raises(SessionExpiredError, match="2FA"):
        client.renew_device_certificate(identity, "test-CSR", "test-proof")
    assert client.is_authenticated()


def test_unusable_provider_preserves_identity(monkeypatch: pytest.MonkeyPatch, profile: tuple) -> None:
    """Несовместимый ключ блокирует вход без смены сохранённого удостоверения."""
    initial = storage._read_state()
    monkeypatch.setattr(windows_keys, "check_key", Mock(side_effect=enrollment.EnrollmentError("TPM required")))
    status = enrollment.get_enrollment_status()
    assert not status["active"] and status["reason"] == "TPM required"
    assert storage._read_state() == initial
