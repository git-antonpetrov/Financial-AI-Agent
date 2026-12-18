"""
Модуль всестороннего тестирования архитектуры Backend-for-Frontend (BFF) и клиента администратора.
Проверяет:
1. Изоляцию фронтенда от прямых сетевых вызовов и утечки JWT-токенов (Zero-Trust).
2. Автономное функционирование RemoteAdminClient (сессии в RAM, авто-ротация Refresh Token, кэш).
3. Интеграцию локальных эндпоинтов sidecar с защитой через X-Local-Secret и валидацию SSRF.
"""

import json
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

# Настройка путей импорта
repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if repo_root not in sys.path:
    sys.path.insert(0, repo_root)

backend_path = os.path.join(repo_root, "src", "admin", "client", "backend")
if backend_path not in sys.path:
    sys.path.insert(0, backend_path)

try:
    from src.admin.client.backend import main
    from src.admin.client.backend.core.remote_client import (
        RemoteAdminClient,
        AuthenticationError,
        SessionExpiredError,
    )
except ImportError:
    import main
    from core.remote_client import (
        RemoteAdminClient,
        AuthenticationError,
        SessionExpiredError,
    )
from fastapi.testclient import TestClient

IPC_SECRET = "unit-ipc-secret"


@pytest.fixture(autouse=True)
def bind_ipc_secret(monkeypatch):
    """Подставляет IPC-секрет, потому что sidecar без секрета отклоняет запросы."""
    monkeypatch.setattr(main, "SIDECAR_IPC_SECRET", IPC_SECRET)


@pytest.mark.parametrize(
    ("status", "body", "error", "expected"),
    [
        (200, {"verified": True}, None, True),
        (200, {"verified": False}, None, False),
        (200, {"verified": 1}, None, False),
        (200, {"verified": "true"}, None, False),
        (200, {}, None, False),
        (403, {"verified": True}, None, False),
        (302, {"verified": True}, None, None),
        (503, {}, None, None),
        (0, {}, requests.exceptions.SSLError(), False),
        (0, {}, requests.Timeout(), None),
        (0, {}, requests.ConnectionError(), None),
        (0, {}, requests.TooManyRedirects(), None),
    ],
)
def test_mtls_probe(status: int, body: dict, error: Exception | None, expected: bool | None) -> None:
    """Проверяет, что индикатор зависит от ответа сервера текущего входа, а не наличия локального токена."""
    remote = main.remote_client
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps(body).encode()
    response._content_consumed = True
    client = TestClient(main.app, headers={"X-Local-Secret": IPC_SECRET})
    with (
        patch.object(remote, "access_token", "test-token"),
        patch.object(remote, "_authenticated_server_url", "https://login.example"),
        patch.object(remote, "server_url", "https://other.example"),
        patch.object(remote, "_get_windows_identity_status", return_value=None),
        patch.object(remote.session, "send", return_value=response, side_effect=error) as send,
    ):
        local = client.get("/api/local/auth/mtls/status").json()
        assert "connected" not in local and "certificate_verified" not in local
        send.assert_not_called()
        result = client.get("/api/local/auth/mtls/status?probe=true")
        assert result.status_code == 200
        assert result.json() == {**local, "connected": expected is True, "certificate_verified": expected}
        send.assert_called_once()
        request = send.call_args.args[0]
        assert request.method == "GET" and request.url == "https://login.example/api/auth/mtls/status"
        assert not {"Authorization", "Cookie", "X-Local-Secret"}.intersection(request.headers)
        assert send.call_args.kwargs["allow_redirects"] is False
        assert 0 < send.call_args.kwargs["timeout"] <= 5


@pytest.mark.parametrize(
    ("route", "expected"),
    [
        ("monitoring", "monitoring"),
        ("documents?status=completed", "documents?limit=50&offset=0&status=completed"),
        ("documents/history?offset=10", "documents/history?limit=50&offset=10"),
    ],
)
def test_dashboard_requires_bound_session(route: str, expected: str) -> None:
    """Проверяет защиту IPC и привязку адреса отчёта к успешному входу."""
    client = TestClient(main.app)
    url = "/api/local/" + route
    response = requests.Response()
    response.status_code = 200
    response._content = b'{"items":[]}'
    response._content_consumed = True
    remote = main.remote_client
    with (
        patch.object(remote, "access_token", None),
        patch.object(remote, "_authenticated_server_url", "http://insecure.example"),
        patch.object(remote, "server_url", "https://other.example"),
        patch.object(remote.session, "send", return_value=response) as send,
    ):
        assert client.get(url).status_code == 403
        client.headers["X-Local-Secret"] = IPC_SECRET
        assert client.get(url).status_code == 401
        remote.access_token = "sample"
        assert client.get(url).status_code == 401
        send.assert_not_called()
        remote._authenticated_server_url = "https://login.example"
        assert client.get(url).json() == {"items": []}
        send.assert_called_once()
        request = send.call_args.args[0]
        assert request.method == "GET" and request.url == "https://login.example/api/" + expected
        assert request.headers["Authorization"] == "Bearer sample" and "X-Local-Secret" not in request.headers
        assert send.call_args.kwargs["allow_redirects"] is False
        response.status_code = 403
        response._content = b"private detail"
        result = client.get(url)
        assert result.status_code == 403 and "private detail" not in result.text


def test_document_limit_uses_bound_session() -> None:
    """Проверяет валидацию, подтверждённое значение и запрет перенаправлений при записи."""
    client = TestClient(main.app, headers={"X-Local-Secret": IPC_SECRET})
    remote = main.remote_client
    response = requests.Response()
    response.status_code = 200
    response._content = b'{"limit":2}'
    response._content_consumed = True
    url = "/api/local/documents/processing-limit"
    with (
        patch.object(remote, "_authenticated_server_url", "https://login.example"),
        patch.object(remote, "server_url", "https://other.example"),
        patch.object(remote, "access_token", "sample"),
        patch.object(remote.session, "send", return_value=response) as send,
    ):
        for value in (True, 0, -1, 1.25, "2", 33):
            assert client.post(url, json={"limit": value}).status_code == 422
        send.assert_not_called()
        assert client.post(url, json={"limit": 2}).json() == {"limit": 2}
        request = send.call_args.args[0]
        assert request.method == "PUT" and request.url == "https://login.example/api/documents/processing-limit"
        assert json.loads(request.body) == {"limit": 2}
        assert send.call_args.kwargs["allow_redirects"] is False
        response.status_code = 403
        assert client.post(url, json={"limit": 3}).status_code == 403
        response.status_code = 302
        assert client.get(url).status_code == 502
        with pytest.raises(ValueError):
            remote.document_request("POST", "/api/documents/processing-limit")


def test_audit_status_filter_preserves_session_denial() -> None:
    """Различает отсутствие сеанса и фильтр статуса события при запросе с обзора."""
    client = TestClient(main.app, headers={"X-Local-Secret": IPC_SECRET})
    remote = main.remote_client
    route = "/api/local/audit/logs?limit=5"
    with (
        patch.object(remote, "is_authenticated", return_value=False) as authenticated,
        patch.object(remote, "get_audit_logs", return_value={"items": []}) as read,
    ):
        assert client.get(route).status_code == 401
        assert client.get(route + "&status=SUCCESS").status_code == 401
        read.assert_not_called()
        authenticated.return_value = True
        assert client.get(route + "&status=SUCCESS").status_code == 200
        read.assert_called_once_with(limit=5, offset=0, actor=None, action=None, status="SUCCESS")


def test_dashboard_discards_result_after_signout() -> None:
    """Исключает показ данных старого сеанса после выхода."""
    client = TestClient(main.app, headers={"X-Local-Secret": IPC_SECRET})
    remote = main.remote_client

    def sign_out(*args, **kwargs):
        """Имитирует выход во время чтения отчёта."""
        remote.access_token = None
        return MagicMock(status_code=200, json=lambda: {"items": ["private"]})

    with (
        patch.object(remote, "access_token", "sample"),
        patch.object(remote, "_authenticated_server_url", "https://login.example"),
        patch.object(remote.session, "request", side_effect=sign_out),
    ):
        result = client.get("/api/local/monitoring")
        assert result.status_code == 502 and "private" not in result.text
        assert client.get("/api/local/documents?limit=200").status_code == 422


@pytest.mark.parametrize("status", ["checking", "old_version"])
def test_catalog_search_excludes_query_from_url(status: str) -> None:
    """Проверяет отправку поискового текста только внутри JSON."""
    client = TestClient(main.app, headers={"X-Local-Secret": IPC_SECRET})
    remote = main.remote_client
    response = requests.Response()
    response.status_code = 200
    response._content = b'{"items":[]}'
    with (
        patch.object(remote, "access_token", "sample"),
        patch.object(remote, "_authenticated_server_url", "https://login.example"),
        patch.object(remote.session, "send", return_value=response) as send,
    ):
        body = {"q": "Тарифы"}
        result = client.post(f"/api/local/documents/search?status={status}", json=body)
        assert result.status_code == 200 and result.headers["Cache-Control"] == "no-store"
        request = send.call_args.args[0]
        assert request.method == "POST" and json.loads(request.body) == body
        assert request.url == f"https://login.example/api/documents/search?limit=50&offset=0&status={status}"
        assert client.get(f"/api/local/documents?status={status}").status_code == 200
        assert send.call_args.args[0].url == f"https://login.example/api/documents?limit=50&offset=0&status={status}"


def test_mtls_probe_requires_authenticated_https() -> None:
    """Исключает обращение к серверу до входа, без секрета IPC и при открытом протоколе."""
    remote = main.remote_client
    client = TestClient(main.app)
    url = "/api/local/auth/mtls/status?probe=true"
    with (
        patch.object(remote, "access_token", None),
        patch.object(remote, "_authenticated_server_url", "http://insecure.example"),
        patch.object(remote, "_get_windows_identity_status", return_value=None),
        patch.object(remote.session, "send") as send,
    ):
        assert client.get(url).status_code == 403
        client.headers["X-Local-Secret"] = IPC_SECRET
        assert client.get(url).status_code == 401
        remote.access_token = "test-token"
        result = client.get(url).json()
        assert result["connected"] is False and result["certificate_verified"] is None
        send.assert_not_called()


def test_remote_admin_client_login_success():
    """Проверяет успешную авторизацию RemoteAdminClient и сохранение сессии в оперативной памяти."""
    client = RemoteAdminClient()
    assert client.is_authenticated() is False

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "access_token": "header.access_jwt.signature",
        "refresh_token": "header.refresh_jwt.signature",
        "role": "admin",
    }

    with patch.object(client.session, "post", return_value=mock_resp) as mock_post:
        res = client.login(
            server_url="https://admin.fin-ai-agent.ru",
            username="admin",
            password="StrongPassword123!",
            otp_code="654321"
        )
        assert res["status"] == "ok"
        assert res["username"] == "admin"
        assert res["role"] == "admin"
        assert client.is_authenticated() is True
        assert client.access_token == "header.access_jwt.signature"
        assert client.refresh_token == "header.refresh_jwt.signature"
        assert client.server_url == "https://admin.fin-ai-agent.ru"

        mock_post.assert_called_once()
        call_kwargs = mock_post.call_args[1]
        assert call_kwargs["data"]["otp_code"] == "654321"
        assert call_kwargs["headers"]["X-OTP-Code"] == "654321"


def test_remote_admin_client_login_errors():
    """Проверяет обработку различных сценариев ошибок аутентификации."""
    client = RemoteAdminClient()

    # 1. Пустой сервер или пароль
    with pytest.raises(AuthenticationError) as exc_info:
        client.login(server_url="", password="pwd")
    assert "Не указан адрес сервера" in str(exc_info.value)

    with pytest.raises(AuthenticationError) as exc_info:
        client.login(server_url="https://admin.bank.ru", password="")
    assert "Пароль не может быть пустым" in str(exc_info.value)

    # 2. Ошибка сервера: требуется 2FA
    mock_401_2fa = MagicMock()
    mock_401_2fa.status_code = 401
    mock_401_2fa.json.return_value = {"detail": "2FA code required"}

    with patch.object(client.session, "post", return_value=mock_401_2fa):
        with pytest.raises(AuthenticationError) as exc_info:
            client.login(server_url="https://admin.bank.ru", password="pwd")
        assert "errorEmptyOtp" in str(exc_info.value)

    # 3. Ошибка сервера: неверный код TOTP
    mock_401_bad_otp = MagicMock()
    mock_401_bad_otp.status_code = 401
    mock_401_bad_otp.json.return_value = {"detail": "Invalid 2FA TOTP code"}

    with patch.object(client.session, "post", return_value=mock_401_bad_otp):
        with pytest.raises(AuthenticationError) as exc_info:
            client.login(server_url="https://admin.bank.ru", password="pwd", otp_code="000000")
        assert "errorBadOtp" in str(exc_info.value)

    # 4. Ошибка сервера: код TOTP уже использован (anti-replay)
    mock_401_reused = MagicMock()
    mock_401_reused.status_code = 401
    mock_401_reused.json.return_value = {"detail": "OTP code has already been used"}

    with patch.object(client.session, "post", return_value=mock_401_reused):
        with pytest.raises(AuthenticationError) as exc_info:
            client.login(server_url="https://admin.bank.ru", password="pwd", otp_code="123456")
        assert "errorOtpReused" in str(exc_info.value)


def test_remote_admin_client_transparent_rtr():
    """Проверяет прозрачную ротацию токена доступа (RTR) при получении статуса 401."""
    client = RemoteAdminClient(server_url="https://admin.bank.ru")
    client.access_token = "expired_access_token"
    client.refresh_token = "valid_refresh_token"

    # Ответ на первый запрос (401)
    mock_resp_401 = MagicMock()
    mock_resp_401.status_code = 401

    # Ответ на повторный запрос (200)
    mock_resp_200 = MagicMock()
    mock_resp_200.status_code = 200
    mock_resp_200.json.return_value = [{"name": "bank", "status": "active"}]

    # Ответ от /api/auth/refresh (200)
    mock_refresh_resp = MagicMock()
    mock_refresh_resp.status_code = 200
    mock_refresh_resp.json.return_value = {
        "access_token": "new_fresh_access_token",
        "refresh_token": "new_fresh_refresh_token"
    }

    call_count = 0
    def mock_request(method, url, **kwargs):
        nonlocal call_count
        call_count += 1
        if "/api/auth/refresh" in url:
            return mock_refresh_resp
        if call_count == 1:
            assert kwargs["headers"]["Authorization"] == "Bearer expired_access_token"
            return mock_resp_401
        else:
            assert kwargs["headers"]["Authorization"] == "Bearer new_fresh_access_token"
            return mock_resp_200

    with patch.object(client.session, "request", side_effect=mock_request):
        resp = client.request("GET", "/api/agent-requests")
        assert resp.status_code == 200
        assert client.access_token == "new_fresh_access_token"
        assert client.refresh_token == "new_fresh_refresh_token"


def test_remote_admin_client_session_expiration():
    """Проверяет сброс сессии и вызов SessionExpiredError при отказе рефреш-токена."""
    client = RemoteAdminClient(server_url="https://admin.bank.ru")
    client.access_token = "expired_access_token"
    client.refresh_token = "stale_refresh_token"

    mock_resp_401 = MagicMock()
    mock_resp_401.status_code = 401

    mock_refresh_fail = MagicMock()
    mock_refresh_fail.status_code = 401

    def mock_request(method, url, **kwargs):
        if "/api/auth/refresh" in url:
            return mock_refresh_fail
        return mock_resp_401

    with patch.object(client.session, "request", side_effect=mock_request):
        with pytest.raises(SessionExpiredError):
            client.request("GET", "/api/agent-requests")

        # Сессия должна быть сброшена
        assert client.is_authenticated() is False
        assert client.access_token is None
        assert client.refresh_token is None



def test_frontend_zero_trust_strict_static_analysis():
    """Проверяет, что только транспортный слой клиента обращается к локальному HTTP API."""
    native = Path(repo_root, "src", "admin", "client", "native")
    transport = (native / "LocalApi.cs").read_text(encoding="utf-8")
    screens = "\n".join(
        path.read_text(encoding="utf-8") for path in native.glob("*.cs") if path.name != "LocalApi.cs"
    )
    for forbidden in ("new HttpClient", "access_token", "refresh_token"):
        assert forbidden not in screens
    for endpoint in ("auth/login", "auth/status", "monitoring", "agent-requests", "process"):
        assert f"/api/local/{endpoint}" in screens
    assert "http://127.0.0.1:{port}/" in transport
    assert "X-Local-Secret" in transport and "?secret=" not in transport
    assert "UseProxy = false" in transport and "AllowAutoRedirect = false" in transport
    assert "/api/local/progress/" in transport


@pytest.mark.parametrize(("filename", "saved_name"), [
    ("reglament.pdf", "reglament.pdf"),
    ("Тарифы банка.pdf", "Тарифы банка.pdf"),
    ("../CON.pdf", "_CON.pdf"),
])
def test_bff_process_endpoint_injects_credentials(filename: str, saved_name: str, tmp_path: Path) -> None:
    """Проверяет подстановку реквизитов и сохранение расширения при передаче файла в pipeline."""
    import io
    test_client = TestClient(main.app, headers={"X-Local-Secret": IPC_SECRET})

    # Настраиваем сессию в remote_client
    with patch.object(main.remote_client, "server_url", "https://localhost:8000"), \
         patch.object(main.remote_client, "access_token", "header.admin_token.sig"), \
         patch.object(main, "TEMP_DIR", str(tmp_path)), \
         patch.object(main.pipeline_executor, "submit") as submit, \
         patch.dict(main.job_queues), patch.dict(main.job_statuses), patch.dict(main.job_creation_times):

        dummy_file = io.BytesIO(b"%PDF-1.4 Mock document")
        res = test_client.post(
            "/api/local/process",
            data={
                "agent_name": "digital",
                "reason": "  Новая редакция  ",
                "use_zero_trust": "false"
            },
            files={"file": (filename, dummy_file, "application/pdf")}
        )

        assert res.status_code == 200
        assert "job_id" in res.json()
        assert res.json()["filename"] == filename

        # Проверяем аргументы переданные в run_pipeline
        submit.assert_called_once()
        target, *args = submit.call_args.args
        assert target is main.run_pipeline
        assert Path(args[1]) == tmp_path / res.json()["job_id"] / saved_name
        assert args[2] == "digital"
        assert args[-1] == "Новая редакция"
        assert args[3] == "https://localhost:8000"
        assert args[4] == "header.admin_token.sig"
