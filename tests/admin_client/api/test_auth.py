"""Проверяет вход и границы доступа локального сеанса."""

from unittest.mock import patch

from src.admin.client.backend.app import create_app
from src.admin.client.backend.remote import agent_requests

IPC_SECRET = "unit-ipc-secret"


def test_local_auth_login_and_status():
    """Проверяет локальную авторизацию через BFF и получение статуса сессии."""
    from fastapi.testclient import TestClient

    app = create_app(IPC_SECRET)

    client = TestClient(app, headers={"X-Local-Secret": IPC_SECRET})

    # 1. Проверка SSRF в server_url при логине
    res_ssrf = client.post(
        "/api/local/auth/login", json={"server_url": "http://192.168.1.1:8000", "password": "secret"}
    )
    assert res_ssrf.status_code == 400
    assert "SSRF protection" in res_ssrf.text

    # 2. Успешный логин с моком remote_client.login
    with patch.object(
        app.state.remote_client,
        "login",
        return_value={
            "status": "ok",
            "username": "admin",
            "role": "admin",
            "server_url": "https://remote.bank.internal",
        },
    ) as mock_login:
        res_ok = client.post(
            "/api/local/auth/login",
            json={"server_url": "https://localhost:8000", "password": "secret", "otp_code": "123456"},
        )
        assert res_ok.status_code == 200
        data = res_ok.json()
        assert data["status"] == "ok"
        assert data["username"] == "admin"
        mock_login.assert_called_once()

    # 3. Проверка статуса авторизации
    with patch.object(
        app.state.remote_client,
        "get_session_info",
        return_value={
            "is_authenticated": True,
            "server_url": "https://localhost:8000",
            "username": "admin",
            "role": "admin",
        },
    ):
        res_status = client.get("/api/local/auth/status")
        assert res_status.status_code == 200
        assert res_status.json()["is_authenticated"] is True

    # 4. Проверка logout
    with patch.object(app.state.remote_client, "logout") as mock_logout:
        res_logout = client.post("/api/local/auth/logout")
        assert res_logout.status_code == 200
        assert res_logout.json() == {"status": "ok"}
        mock_logout.assert_called_once()


def test_local_request_endpoints_unauthorized_and_authorized():
    """Проверяет эндпоинты управления заявками через BFF."""
    from fastapi.testclient import TestClient

    app = create_app(IPC_SECRET)

    client = TestClient(app, headers={"X-Local-Secret": IPC_SECRET})

    # 1. Запрос списка заявок без авторизации возвращает 401
    with patch.object(app.state.remote_client, "is_authenticated", return_value=False):
        res_unauth = client.get("/api/local/agent-requests")
        assert res_unauth.status_code == 401
        assert "not authenticated" in res_unauth.text

    # 2. Авторизованные вызовы
    with patch.object(app.state.remote_client, "is_authenticated", return_value=True):
        assert client.get("/api/local/agents").status_code == 404
        # Agent requests
        with patch.object(agent_requests, "get_agent_requests", return_value=[{"id": 1, "agent": "invest"}]):
            res_reqs = client.get("/api/local/agent-requests")
            assert res_reqs.status_code == 200
            assert len(res_reqs.json()) == 1

        # Approve
        with patch.object(agent_requests, "approve_agent_requests", return_value={"approved": [1]}):
            res_approve = client.post("/api/local/agent-requests/approve", json={"request_ids": [1]})
            assert res_approve.status_code == 200
            assert res_approve.json()["approved"] == [1]

        # Reject
        with patch.object(agent_requests, "reject_agent_requests", return_value={"rejected": [1]}):
            res_reject = client.post("/api/local/agent-requests/reject", json={"request_ids": [1]})
            assert res_reject.status_code == 200
            assert res_reject.json()["rejected"] == [1]


def test_upload_requires_active_session():
    """Отклоняет прямые реквизиты вместо входа через приложение."""
    from fastapi.testclient import TestClient

    client = TestClient(create_app(IPC_SECRET), headers={"X-Local-Secret": IPC_SECRET})
    response = client.post(
        "/api/local/process",
        data={"agent_name": "main", "admin_token": "x.y.z", "server_url": "https://localhost"},
        files={"file": ("doc.txt", b"text")},
    )
    assert response.status_code == 401
