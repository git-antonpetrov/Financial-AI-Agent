"""Проверяет выбор платформы и безопасный запуск без аппаратных ключей."""

from types import SimpleNamespace

import pytest
import requests
from fastapi.testclient import TestClient

from src.admin.client.backend.app import create_app
from src.admin.client.backend.platforms import security
from src.admin.client.backend.platforms.windows import keys, schannel, tpm
from src.admin.client.backend.security.identity import EnrollmentError, WindowsIdentity
from src.admin.client.backend.security.mtls import WindowsMtlsSession
from src.admin.client.backend.security.signing.signer import ZeroTrustClientSigner


@pytest.mark.parametrize("system", ["darwin", "linux", "other"])
def test_unsupported_security_preserves_ipc(monkeypatch: pytest.MonkeyPatch, system: str) -> None:
    """Запуск и снимок доступны, регистрация, подпись и mTLS закрыты до обращения в сеть."""
    monkeypatch.setattr(security, "sys", SimpleNamespace(platform=system))
    info = security.capabilities()
    assert not info["supported"] and info["reason"] and info["platform"] == system
    with TestClient(create_app("test-credential"), headers={"X-Local-Secret": "test-credential"}) as client:
        assert client.get("/ipc/state").status_code == 200
        status = client.get("/api/local/security/enrollment").json()
        assert status["reason"] == info["reason"] and not status["active"]
        assert client.post("/api/local/security/enrollment/request").status_code == 422
    with pytest.raises(EnrollmentError) as error:
        ZeroTrustClientSigner()
    assert str(error.value) == info["reason"]
    with WindowsMtlsSession() as session, pytest.raises(requests.exceptions.SSLError) as tls:
        session.cert = ("client.crt", "client.key")
        session.get("https://example.invalid/")
    assert str(tls.value) == info["reason"]


def test_windows_without_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    """Отсутствие TPM исключает создание CSR и подмену аппаратного ключа."""
    monkeypatch.setattr(security, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(tpm.HardwareSigningBridge, "is_tpm_available", lambda: False)
    assert not security.capabilities()["supported"]
    with pytest.raises(EnrollmentError, match="TPM"):
        keys.create_request("test")
    with pytest.raises(requests.exceptions.SSLError, match="TPM"):
        schannel.send(requests.Request("GET", "https://example.invalid/").prepare(),
                       WindowsIdentity("A" * 40, "", "", ""), 1.0)


def test_hardware_rsa_lengths() -> None:
    """Использует 3072 при наличии и разрешённые политикой 2048 на ограниченном TPM."""
    assert tpm._choose_rsa_bits(1024, 4096, 1024) == 3072
    assert tpm._choose_rsa_bits(1024, 2048, 1024) == 2048
    assert tpm._choose_rsa_bits(2048, 2048, 0) == 2048
    with pytest.raises(EnrollmentError, match="RSA"):
        tpm._choose_rsa_bits(512, 1024, 512)
