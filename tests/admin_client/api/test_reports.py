"""Проверяет запросы отчётов, каталога и состояния mTLS."""

import json
from unittest.mock import MagicMock, patch

import pytest
import requests
from fastapi.testclient import TestClient

from src.admin.client.backend.app import create_app
from src.admin.client.backend.remote import audit, documents
from src.admin.client.backend.security.identity import WindowsIdentity

IPC_SECRET = "unit-ipc-secret"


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
    app = create_app(IPC_SECRET)
    remote = app.state.remote_client
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps(body).encode()
    response._content_consumed = True
    client = TestClient(app, headers={"X-Local-Secret": IPC_SECRET})
    expected_state = "connected" if expected is True else "mtls_rejected" if expected is False else "unreachable"
    with (
        patch.object(remote, "access_token", "test-token"),
        patch.object(remote, "_authenticated_server_url", "https://login.example"),
        patch.object(remote, "server_url", "https://other.example"),
        patch.object(remote, "_get_windows_identity_status", return_value=WindowsIdentity("A" * 40, "", "", "")),
        patch.object(remote.session, "send", return_value=response, side_effect=error) as send,
    ):
        local = client.get("/api/local/auth/mtls/status").json()
        assert local["connected"] is False
        assert local["certificate_verified"] is None
        assert local["connection_state"] == "unknown"
        assert "connection" in local and "renewal" in local
        send.assert_not_called()
        result = client.post("/api/local/auth/mtls/probe")
        assert result.status_code == 200
        payload = result.json()
        assert payload["connected"] is (expected is True)
        assert payload["certificate_verified"] is expected
        assert payload["connection_state"] == expected_state
        assert payload["connection"]["state"] == expected_state
        send.assert_called_once()
        request = send.call_args.args[0]
        assert request.method == "GET" and request.url == "https://login.example/api/auth/mtls/status"
        assert not {"Authorization", "Cookie", "X-Local-Secret"}.intersection(request.headers)
        assert send.call_args.kwargs["allow_redirects"] is False
        assert 0 < send.call_args.kwargs["timeout"] <= 5


def test_mtls_probe_without_certificate_reports_enrollment_required() -> None:
    """Фиксирует enrollment_required без сетевого вызова, если mTLS-сертификат не настроен."""
    app = create_app(IPC_SECRET)
    remote = app.state.remote_client
    client = TestClient(app, headers={"X-Local-Secret": IPC_SECRET})
    with (
        patch.object(remote, "access_token", "test-token"),
        patch.object(remote, "_authenticated_server_url", "https://login.example"),
        patch.object(remote, "_get_windows_identity_status", return_value=None),
        patch.object(remote.session, "cert", None),
        patch.object(remote.session, "send") as send,
    ):
        result = client.post("/api/local/auth/mtls/probe")
        assert result.status_code == 200
        payload = result.json()
        assert payload["connected"] is False
        assert payload["connection_state"] == "enrollment_required"
        assert payload["reason"] == "enrollment_required"
        send.assert_not_called()


@pytest.mark.parametrize(
    ("route", "expected"),
    [
        ("monitoring", "monitoring"),
        ("documents?status=applicable", "documents?limit=50&offset=0&status=applicable"),
        ("documents/history?offset=10", "documents/history?limit=50&offset=10"),
    ],
)
def test_dashboard_requires_bound_session(route: str, expected: str) -> None:
    """Проверяет защиту IPC и привязку адреса отчёта к успешному входу."""
    app = create_app(IPC_SECRET)
    client = TestClient(app)
    url = "/api/local/" + route
    response = requests.Response()
    response.status_code = 200
    is_monitoring = route == "monitoring"
    payload = (
        {"status": "unavailable", "snapshot": None, "certificates": [], "checks": []}
        if is_monitoring
        else {"items": []}
    )
    response._content = json.dumps(payload).encode()
    response._content_consumed = True
    remote = app.state.remote_client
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
        body = client.get(url).json()
        if is_monitoring:
            assert body["status"] == "unavailable" and body["snapshot"] is None
        else:
            assert body == {"items": []}
        send.assert_called_once()
        request = send.call_args.args[0]
        assert request.method == "GET" and request.url == "https://login.example/api/" + expected
        assert request.headers["Authorization"] == "Bearer sample" and "X-Local-Secret" not in request.headers
        assert send.call_args.kwargs["allow_redirects"] is False
        response.status_code = 403
        response._content = b"private detail"
        result = client.get(url + ("?refresh=true" if is_monitoring else ""))
        assert result.status_code == 403 and "private detail" not in result.text


def test_document_limit_uses_bound_session() -> None:
    """Проверяет валидацию, подтверждённое значение и запрет перенаправлений при записи."""
    app = create_app(IPC_SECRET)
    client = TestClient(app, headers={"X-Local-Secret": IPC_SECRET})
    remote = app.state.remote_client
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
        assert client.post(url, json={"limit": 2}).json()["limits"]["server"]["value"] == 2
        request = send.call_args.args[0]
        assert request.method == "PUT" and request.url == "https://login.example/api/documents/processing-limit"
        assert json.loads(request.body) == {"limit": 2}
        assert send.call_args.kwargs["allow_redirects"] is False
        response.status_code = 403
        assert client.post(url, json={"limit": 3}).status_code == 403
        response.status_code = 302
        assert client.get(url).status_code == 502
        with pytest.raises(ValueError):
            documents.document_request(remote, "POST", "/api/documents/processing-limit")


def test_audit_tls_error_preserves_session() -> None:
    """Сохраняет сеанс после сбоя TLS при чтении журнала."""
    app = create_app(IPC_SECRET)
    client = TestClient(app, headers={"X-Local-Secret": IPC_SECRET})
    with (
        patch.object(app.state.remote_client, "is_authenticated", return_value=True),
        patch.object(audit, "get_audit_logs", side_effect=requests.exceptions.SSLError("private")) as read,
    ):
        result = client.get("/api/local/audit/logs")
        assert result.status_code == 502
        assert result.json()["code"] == "remote_unavailable"
        assert "private" not in result.text
        read.side_effect = None
        read.return_value = {"items": []}
        assert client.get("/api/local/audit/logs").status_code == 200


def test_audit_status_filter_preserves_session_denial() -> None:
    """Различает отсутствие сеанса и фильтр статуса события при запросе с обзора."""
    app = create_app(IPC_SECRET)
    client = TestClient(app, headers={"X-Local-Secret": IPC_SECRET})
    remote = app.state.remote_client
    route = "/api/local/audit/logs?limit=5"
    with (
        patch.object(remote, "is_authenticated", return_value=False) as authenticated,
        patch.object(audit, "get_audit_logs", return_value={"items": []}) as read,
    ):
        assert client.get(route).status_code == 401
        assert client.get(route + "&status=SUCCESS").status_code == 401
        read.assert_not_called()
        authenticated.return_value = True
        assert client.get(route + "&status=SUCCESS").status_code == 200
        read.assert_called_once_with(remote, limit=5, offset=0, actor=None, action=None, status="SUCCESS")


def test_dashboard_discards_result_after_signout() -> None:
    """Исключает показ данных старого сеанса после выхода."""
    app = create_app(IPC_SECRET)
    client = TestClient(app, headers={"X-Local-Secret": IPC_SECRET})
    remote = app.state.remote_client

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


@pytest.mark.parametrize("status", ["applicable", "informational", "not_applicable", "unknown"])
def test_catalog_search_excludes_query_from_url(status: str) -> None:
    """Проверяет отправку поискового текста только внутри JSON и фильтр legal_status."""
    app = create_app(IPC_SECRET)
    client = TestClient(app, headers={"X-Local-Secret": IPC_SECRET})
    remote = app.state.remote_client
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
        assert "q=" not in request.url
        assert client.get(f"/api/local/documents?status={status}").status_code == 200
        assert send.call_args.args[0].url == f"https://login.example/api/documents?limit=50&offset=0&status={status}"


@pytest.mark.parametrize("status", ["checking", "processing", "completed", "error", "repealed", "old_version"])
def test_catalog_rejects_legacy_processing_status(status: str) -> None:
    """Отклоняет устаревший статус обработки каталога до обращения к серверу."""
    app = create_app(IPC_SECRET)
    client = TestClient(app, headers={"X-Local-Secret": IPC_SECRET})
    remote = app.state.remote_client
    with (
        patch.object(remote, "access_token", "sample"),
        patch.object(remote, "_authenticated_server_url", "https://login.example"),
        patch.object(remote.session, "send") as send,
    ):
        assert client.get(f"/api/local/documents?status={status}").status_code == 422
        assert client.post(f"/api/local/documents/search?status={status}", json={"q": "Тарифы"}).status_code == 422
        send.assert_not_called()


def test_catalog_proxies_published_revision_fields() -> None:
    """Проксирует опубликованную редакцию каталога без подмены полей ответа."""
    app = create_app(IPC_SECRET)
    client = TestClient(app, headers={"X-Local-Secret": IPC_SECRET})
    remote = app.state.remote_client
    payload = {
        "total": 1,
        "items": [
            {
                "revision_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "document_id": "11111111-2222-3333-4444-555555555555",
                "filename": "policy.pdf",
                "file_hash": "abc123",
                "created_at": "2026-12-01T00:00:00Z",
                "published_at": "2026-12-02T00:00:00Z",
                "publication": "published",
                "legal_status": "applicable",
            }
        ],
    }
    response = requests.Response()
    response.status_code = 200
    response._content = json.dumps(payload).encode()
    response._content_consumed = True
    with (
        patch.object(remote, "access_token", "sample"),
        patch.object(remote, "_authenticated_server_url", "https://login.example"),
        patch.object(remote.session, "send", return_value=response),
    ):
        assert client.get("/api/local/documents?limit=20&offset=0").json() == payload
        assert client.post("/api/local/documents/search?limit=20&offset=0", json={"q": "policy"}).json() == payload


def test_mtls_probe_requires_authenticated_https() -> None:
    """Исключает обращение к серверу до входа, без секрета IPC и при открытом протоколе."""
    app = create_app(IPC_SECRET)
    remote = app.state.remote_client
    client = TestClient(app)
    url = "/api/local/auth/mtls/probe"
    with (
        patch.object(remote, "access_token", None),
        patch.object(remote, "_authenticated_server_url", "http://insecure.example"),
        patch.object(remote, "_get_windows_identity_status", return_value=WindowsIdentity("A" * 40, "", "", "")),
        patch.object(remote.session, "send") as send,
    ):
        assert client.post(url).status_code == 403
        client.headers["X-Local-Secret"] = IPC_SECRET
        assert client.post(url).status_code == 401
        remote.access_token = "test-token"
        result = client.post(url).json()
        assert result["connected"] is False and result["certificate_verified"] is None
        assert result["connection_state"] == "unreachable"
        send.assert_not_called()
