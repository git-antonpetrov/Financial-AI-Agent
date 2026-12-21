"""Проверяет регистрацию сертификата Windows через защищённый API sidecar."""

from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from src.admin.client.backend.api import enrollment, uploads
from src.admin.client.backend.app import create_app

_ENROLLMENT_URL = "/api/local/security/enrollment"
_IPC_HEADERS = {"X-Local-Secret": "windows-enrollment-ipc-test"}
_REQUEST_ID = "a" * 32


@pytest.fixture
def ipc_client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """Создаёт локальный клиент с учебным IPC-секретом."""
    return TestClient(create_app(_IPC_HEADERS["X-Local-Secret"]))


def test_windows_enrollment_routes_require_ipc_secret(
    ipc_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Отклоняет анонимные и межсайтовые запросы до доступа к хранилищу."""
    get_status, prepare, install, renew = Mock(), Mock(), Mock(), Mock()
    monkeypatch.setattr(enrollment, "get_enrollment_status", get_status)
    monkeypatch.setattr(enrollment, "prepare_request", prepare)
    monkeypatch.setattr(enrollment, "install_response", install)
    monkeypatch.setattr(enrollment, "renew_windows_identity", renew)

    assert ipc_client.get(_ENROLLMENT_URL).status_code == 403
    assert ipc_client.post(f"{_ENROLLMENT_URL}/request").status_code == 403
    assert ipc_client.post(f"{_ENROLLMENT_URL}/install").status_code == 403
    assert ipc_client.post(f"{_ENROLLMENT_URL}/renew").status_code == 403
    rejected = ipc_client.post(
        f"{_ENROLLMENT_URL}/request",
        headers={**_IPC_HEADERS, "Origin": "https://untrusted.example"},
    )
    assert rejected.status_code == 403
    get_status.assert_not_called()
    prepare.assert_not_called()
    install.assert_not_called()
    renew.assert_not_called()


def test_windows_enrollment_exposes_public_csr_and_installs_response(
    ipc_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Передаёт только публичную заявку и завершает сессию после активации сертификата."""
    request = {"request_id": _REQUEST_ID, "csr_pem": "public-test-csr", "csr_sha256": "b" * 64}
    result = {"thumbprint": "c" * 40, "expires_at": "2030-01-01T00:00:00Z"}
    remote_client = Mock()
    remote_client.is_authenticated.return_value = True
    install = Mock(return_value=result)
    monkeypatch.setattr(
        enrollment, "get_enrollment_status", lambda: {"supported": True, "active": False, "pending": request}
    )
    prepare = Mock(return_value=request)
    monkeypatch.setattr(enrollment, "prepare_request", prepare)
    monkeypatch.setattr(enrollment, "install_response", install)
    monkeypatch.setattr(ipc_client.app.state, "remote_client", remote_client)

    fetched = ipc_client.get(_ENROLLMENT_URL, headers=_IPC_HEADERS)
    prepared = ipc_client.post(f"{_ENROLLMENT_URL}/request", headers=_IPC_HEADERS)
    installed = ipc_client.post(
        f"{_ENROLLMENT_URL}/install",
        headers=_IPC_HEADERS,
        json={"request_id": _REQUEST_ID, "certificate_pem": "public-test-certificate"},
    )

    assert fetched.status_code == prepared.status_code == installed.status_code == 200
    assert fetched.json()["pending"] == prepared.json() == request
    prepare.assert_called_once_with(replace_pending=False)
    assert installed.json() == result
    install.assert_called_once_with(_REQUEST_ID, "public-test-certificate")
    remote_client.logout.assert_called_once()


def test_windows_enrollment_keeps_session_on_invalid_response(
    ipc_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Возвращает отказ установки и оставляет действующую сессию при неверном ответе."""
    remote_client = Mock()
    install = Mock(side_effect=enrollment.EnrollmentError("Публичный сертификат не соответствует запросу."))
    monkeypatch.setattr(enrollment, "install_response", install)
    monkeypatch.setattr(ipc_client.app.state, "remote_client", remote_client)

    rejected = ipc_client.post(
        f"{_ENROLLMENT_URL}/install",
        headers=_IPC_HEADERS,
        json={"request_id": _REQUEST_ID, "certificate_pem": "invalid-certificate"},
    )
    oversized = ipc_client.post(
        f"{_ENROLLMENT_URL}/install",
        headers=_IPC_HEADERS,
        json={"request_id": _REQUEST_ID, "certificate_pem": "a" * 32769},
    )

    assert rejected.status_code == oversized.status_code == 422
    assert rejected.json()["detail"] == "Публичный сертификат не соответствует запросу."
    install.assert_called_once()
    remote_client.logout.assert_not_called()


def test_invalid_windows_identity_blocks_rag_enqueue(
    ipc_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Не ставит документ в очередь с недействительным удостоверением Windows."""
    message = "Активный сертификат Windows недействителен. Обнови регистрацию."
    identity = Mock(side_effect=enrollment.EnrollmentError(message))
    executor = Mock()
    monkeypatch.setattr(uploads, "get_active_windows_identity", identity)
    monkeypatch.setattr(ipc_client.app.state.jobs, "submit", executor.submit)
    monkeypatch.setattr(
        ipc_client.app.state.remote_client, "upload_credentials", lambda: ("https://localhost", "session")
    )

    rejected = ipc_client.post(
        "/api/local/process",
        headers=_IPC_HEADERS,
        data={
            "agent_name": "main",
            "server_url": "https://127.0.0.1:8000",
            "admin_token": "header.payload.signature",
        },
        files={"file": ("document.txt", b"Study document", "text/plain")},
    )

    assert rejected.status_code == 422
    assert rejected.json()["detail"] == message
    executor.submit.assert_not_called()


def test_windows_enrollment_can_restart_pending_request(
    ipc_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Явно передаёт в хранилище замену ожидающего запроса."""
    request = {"request_id": "c" * 32, "csr_pem": "new-public-test-csr", "csr_sha256": "d" * 64}
    prepare = Mock(return_value=request)
    monkeypatch.setattr(enrollment, "prepare_request", prepare)

    response = ipc_client.post(f"{_ENROLLMENT_URL}/request?replace_pending=true", headers=_IPC_HEADERS)

    assert response.status_code == 200
    assert response.json() == request
    prepare.assert_called_once_with(replace_pending=True)


def test_renewal_ipc_requires_local_session_and_keeps_it_after_success(
    ipc_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Запускает продление с удалённой сессией по IPC без отдельного одобрения."""
    remote_client = Mock()
    remote_client.is_authenticated.return_value = False
    monkeypatch.setattr(ipc_client.app.state, "remote_client", remote_client)
    renew = Mock(return_value={"status": "renewed"})
    monkeypatch.setattr(enrollment, "renew_windows_identity", renew)

    assert ipc_client.post(f"{_ENROLLMENT_URL}/renew", headers=_IPC_HEADERS).status_code == 401
    renew.assert_not_called()
    remote_client.is_authenticated.return_value = True
    response = ipc_client.post(f"{_ENROLLMENT_URL}/renew", headers=_IPC_HEADERS)
    assert response.status_code == 200
    assert response.json() == {"status": "renewed"}
    renew.assert_called_once_with(remote_client.renew_device_certificate)
    remote_client.logout.assert_not_called()
