"""Проверяет вход и обновление сессии."""

from unittest.mock import MagicMock, patch

import pytest
import requests

from src.admin.client.backend.remote.errors import AuthenticationError, SessionExpiredError
from src.admin.client.backend.remote.session import RemoteAdminClient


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
            otp_code="654321",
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
    client._authenticated_server_url = client.server_url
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
        "refresh_token": "new_fresh_refresh_token",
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
    client._authenticated_server_url = client.server_url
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


def test_remote_admin_client_login_role_fallback_via_me():
    """Запрашивает /api/auth/me, если ответ /login старой версии сервера не содержит role."""
    client = RemoteAdminClient()
    login_resp = MagicMock()
    login_resp.status_code = 200
    login_resp.json.return_value = {
        "access_token": "header.access_jwt.signature",
        "refresh_token": "header.refresh_jwt.signature",
    }
    me_resp = MagicMock()
    me_resp.status_code = 200
    me_resp.json.return_value = {"username": "ops_admin", "role": "operator"}

    with (
        patch.object(client.session, "post", return_value=login_resp),
        patch.object(client.session, "get", return_value=me_resp) as mock_get,
    ):
        res = client.login(server_url="https://admin.fin-ai-agent.ru", username="ops_admin", password="StrongPassword123!")

    assert res["role"] == "operator"
    assert client.public_identity()[3] == "operator"
    mock_get.assert_called_once_with(
        "https://admin.fin-ai-agent.ru/api/auth/me",
        headers={"Authorization": "Bearer header.access_jwt.signature"},
        timeout=10.0,
        allow_redirects=False,
    )


def test_remote_admin_client_repeated_401_after_refresh_clears_session() -> None:
    """Сбрасывает сессию и бросает SessionExpiredError при повторном 401 после успешного refresh."""
    client = RemoteAdminClient(server_url="https://admin.bank.ru")
    client._authenticated_server_url = client.server_url
    client.access_token = "expired_access_token"
    client.refresh_token = "valid_refresh_token"
    client.username = "admin"
    client.role = "admin"

    first_401 = MagicMock()
    first_401.status_code = 401
    first_401.raise_for_status.side_effect = requests.HTTPError("401 first")

    second_401 = MagicMock()
    second_401.status_code = 401
    second_401.raise_for_status.side_effect = requests.HTTPError("401 second")

    refresh_ok = MagicMock()
    refresh_ok.status_code = 200
    refresh_ok.json.return_value = {
        "access_token": "fresh_access_token",
        "refresh_token": "fresh_refresh_token",
    }

    request_calls: list[str] = []

    def mock_request(method: str, url: str, **kwargs: object) -> MagicMock:
        """Возвращает 401 на оба обращения к защищённому ресурсу."""
        request_calls.append(kwargs["headers"]["Authorization"])  # type: ignore[index]
        return first_401 if len(request_calls) == 1 else second_401

    with (
        patch.object(client.session, "request", side_effect=mock_request),
        patch.object(client.session, "post", return_value=refresh_ok) as mock_post,
    ):
        with pytest.raises(SessionExpiredError, match="Сеанс истёк"):
            client.request("GET", "/api/agent-requests")

    assert request_calls == ["Bearer expired_access_token", "Bearer fresh_access_token"]
    mock_post.assert_called_once()
    first_401.close.assert_called_once()
    second_401.close.assert_called_once()
    assert client.is_authenticated() is False
    assert client.access_token is None
    assert client.refresh_token is None
    assert client.username is None
    assert client.role is None

