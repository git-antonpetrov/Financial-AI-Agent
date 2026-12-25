"""Проверяет локальные маршруты журнала аудита и проверку целостности цепочки."""

import json
from unittest.mock import patch

import requests
from fastapi.testclient import TestClient

from src.admin.client.backend.app import create_app
from src.admin.client.backend.remote import audit
from src.admin.client.backend.remote.errors import SessionExpiredError

IPC_SECRET = "unit-ipc-secret"


def test_audit_verify_requires_secret_and_bound_session() -> None:
    """Проверяет защиту IPC, привязку к HTTPS-сеансу и проксирование GET /api/local/audit/verify."""
    app = create_app(IPC_SECRET)
    client = TestClient(app)
    remote = app.state.remote_client
    response = requests.Response()
    response.status_code = 200
    response._content = json.dumps({"valid": True, "checked_entries": 12}).encode()
    response._content_consumed = True

    with (
        patch.object(remote, "access_token", None),
        patch.object(remote, "_authenticated_server_url", "http://insecure.example"),
        patch.object(remote, "server_url", "https://other.example"),
        patch.object(remote.session, "send", return_value=response) as send,
    ):
        assert client.get("/api/local/audit/verify").status_code == 403
        client.headers["X-Local-Secret"] = IPC_SECRET
        assert client.get("/api/local/audit/verify").status_code == 401
        remote.access_token = "sample-token"
        assert client.get("/api/local/audit/verify").status_code == 401
        send.assert_not_called()

        remote._authenticated_server_url = "https://login.example"
        result = client.get("/api/local/audit/verify")
        assert result.status_code == 200
        assert result.json() == {"valid": True, "checked_entries": 12}
        send.assert_called_once()
        request = send.call_args.args[0]
        assert request.method == "GET"
        assert request.url == "https://login.example/api/audit/verify"
        assert request.headers["Authorization"] == "Bearer sample-token"
        assert "X-Local-Secret" not in request.headers
        assert send.call_args.kwargs["allow_redirects"] is False


def test_audit_verify_maps_remote_and_session_errors() -> None:
    """Преобразует ошибки транспорта в 502 и истечение сеанса в 401 без утечки деталей."""
    app = create_app(IPC_SECRET)
    client = TestClient(app, headers={"X-Local-Secret": IPC_SECRET})
    remote = app.state.remote_client

    with (
        patch.object(remote, "is_authenticated", return_value=True),
        patch.object(audit, "verify_audit_log", side_effect=requests.exceptions.SSLError("private detail")),
    ):
        result = client.get("/api/local/audit/verify")
        assert result.status_code == 502
        assert result.json()["code"] == "remote_unavailable"
        assert "private detail" not in result.text

    with (
        patch.object(remote, "is_authenticated", return_value=True),
        patch.object(audit, "verify_audit_log", side_effect=SessionExpiredError("Сеанс истёк")),
    ):
        result = client.get("/api/local/audit/verify")
        assert result.status_code == 401
        assert result.json()["code"] == "unauthorized"
