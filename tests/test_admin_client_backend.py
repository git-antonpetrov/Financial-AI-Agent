"""
Модуль тестирования функциональности локального бэкенда admin_client и защиты от SSRF.
"""

import asyncio
import json
import os
import subprocess
import sys
import pytest
from unittest.mock import patch
import socket

# Подключаем backend admin_client к sys.path
backend_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src", "admin_client", "backend"))
if backend_path not in sys.path:
    sys.path.insert(0, backend_path)


from fastapi import HTTPException
from main import validate_server_url

IPC_SECRET = "unit-ipc-secret"


@pytest.fixture(autouse=True)
def bind_ipc_secret(monkeypatch):
    """Подставляет IPC-секрет, потому что sidecar без секрета отклоняет запросы."""
    import main

    monkeypatch.setattr(main, "SIDECAR_IPC_SECRET", IPC_SECRET)


def test_validate_server_url_allows_localhost_and_public():
    """Проверяет успешный пропуск локальных адресов разработки и публичных доменов."""
    # Локальные адреса должны быть разрешены
    validate_server_url("http://localhost:8001")
    validate_server_url("http://127.0.0.1:8005")
    validate_server_url("http://[::1]:8005")

    # Публичный домен (при моке публичного IP)
    with patch("socket.getaddrinfo") as mock_dns:
        mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        validate_server_url("https://example.com")


def test_validate_server_url_rejects_invalid_schemes():
    """Проверяет отклонение некорректных схем URL и пустых адресов."""
    with pytest.raises(HTTPException) as exc_info:
        validate_server_url("ftp://example.com")
    assert exc_info.value.status_code == 400

    with pytest.raises(HTTPException) as exc_info:
        validate_server_url("file:///etc/passwd")
    assert exc_info.value.status_code == 400

    with pytest.raises(HTTPException) as exc_info:
        validate_server_url("")
    assert exc_info.value.status_code == 400


def test_validate_server_url_blocks_private_and_metadata_ips():
    """Проверяет блокировку прямых приватных IP и сервисов облачных метаданных (SSRF)."""
    # 192.168.x.x
    with pytest.raises(HTTPException) as exc_info:
        validate_server_url("http://192.168.1.1:8080")
    assert exc_info.value.status_code == 400
    assert "SSRF protection" in exc_info.value.detail

    # 10.x.x.x
    with pytest.raises(HTTPException) as exc_info:
        validate_server_url("http://10.0.0.1:9000")
    assert exc_info.value.status_code == 400
    assert "SSRF protection" in exc_info.value.detail

    # 169.254.169.254 (Cloud metadata)
    with pytest.raises(HTTPException) as exc_info:
        validate_server_url("http://169.254.169.254/latest/meta-data/")
    assert exc_info.value.status_code == 400
    assert "SSRF protection" in exc_info.value.detail


def test_validate_server_url_blocks_dns_rebinding_to_private():
    """Проверяет блокировку DNS-имен, резолвящихся во внутренние приватные подсети."""
    with patch("socket.getaddrinfo") as mock_dns:
        mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.200.1.10", 80))]
        with pytest.raises(HTTPException) as exc_info:
            validate_server_url("http://internal-corp-service.local")
        assert exc_info.value.status_code == 400
        assert "SSRF protection" in exc_info.value.detail


def test_validate_server_url_handles_unresolvable_hosts():
    """Проверяет корректную обработку ошибки резолвинга DNS."""
    with patch("socket.getaddrinfo", side_effect=socket.gaierror("Name or service not known")):
        with pytest.raises(HTTPException) as exc_info:
            validate_server_url("http://non-existent-hostname-xyz.org")
        assert exc_info.value.status_code == 400
        assert "unable to resolve hostname" in exc_info.value.detail


def test_admin_client_ports_dynamic_configuration():
    """Проверяет, что родитель получает выбранный ОС порт уже занятого loopback-сокета."""
    script = """
import runpy
import sys
import uvicorn

def start(self, sockets):
    host, port = sockets[0].getsockname()
    assert host == "127.0.0.1"
    assert port > 0
    print(f"BOUND={port}")

uvicorn.Server.run = start
sys.argv = ["main.py", "--port", "0"]
runpy.run_path("main.py", run_name="__main__")
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=backend_path,
        input="",
        env={**os.environ, "SIDECAR_IPC_SECRET": IPC_SECRET},
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    announcement, actual = result.stdout.splitlines()[-2:]
    assert announcement.startswith("SIDECAR_PORT=")
    assert announcement.removeprefix("SIDECAR_PORT=") == actual.removeprefix("BOUND=")


@pytest.mark.parametrize("terminal", ["completed", "done", "skipped", "error"])
def test_progress_stream_with_header_only(terminal):
    """Проверяет передачу событий и освобождение очереди на штатном маршруте SSE."""
    import main
    from fastapi.testclient import TestClient

    events = [{"status": "processing", "message": "Файл"}, {"status": terminal, "message": "Result"}]
    job = "test-local-progress"
    queue = asyncio.Queue()
    for event in events:
        queue.put_nowait(event)
    with patch.dict(main.job_queues, {job: queue}):
        client = TestClient(main.app)
        url = f"/api/local/progress/{job}"
        assert client.get(url, params={"secret": IPC_SECRET}).status_code == 403
        response = client.get(url, headers={"X-Local-Secret": IPC_SECRET})
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        assert [json.loads(line[5:]) for line in response.text.splitlines() if line.startswith("data:")] == events
        assert job not in main.job_queues
        assert client.get(url, headers={"X-Local-Secret": IPC_SECRET}).status_code == 404


def test_ipc_security_guard_enforces_secret():
    """Проверяет отклонение запросов без токена рукопожатия или с неверным токеном."""
    from fastapi.testclient import TestClient
    import main

    test_secret = "test-crypto-ipc-secret-123456"
    with patch.object(main, "SIDECAR_IPC_SECRET", test_secret):
        client = TestClient(main.app, headers={})

        # 1. Запрос без токена блокируется middleware (403)
        res_no_token = client.post("/api/local/process")
        assert res_no_token.status_code == 403
        assert "Forbidden: Invalid or missing IPC secret" in res_no_token.text

        # 2. Запрос с неверным токеном в заголовке блокируется middleware (403)
        res_bad_token = client.post("/api/local/process", headers={"X-Local-Secret": "wrong-secret"})
        assert res_bad_token.status_code == 403

        # 3. Запрос с корректным заголовком X-Local-Secret успешно проходит middleware (получает 422 из-за отсутствия полей формы)
        res_good_header = client.post("/api/local/process", headers={"X-Local-Secret": test_secret})
        assert res_good_header.status_code == 422

        # 4. Запрос с секретом в query не принимается
        res_good_query = client.post(f"/api/local/process?secret={test_secret}")
        assert res_good_query.status_code == 403


def test_ipc_security_guard_rejects_unauthorized_origin():
    """Проверяет блокировку запросов с недоверенным Origin."""
    from fastapi.testclient import TestClient
    import main

    client = TestClient(main.app, headers={"X-Local-Secret": IPC_SECRET})
    res_bad_origin = client.get(
        "/api/local/progress/dummy-job",
        headers={"Origin": "http://evil-attacker-site.com"}
    )
    assert res_bad_origin.status_code == 403
    assert "Forbidden: Invalid origin" in res_bad_origin.text


def test_pyinstaller_spec_hardening():
    """Проверяет настройки безопасности и обфускации в PyInstaller spec-файле."""
    spec_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src", "admin_client", "backend", "admin-backend.spec"))
    with open(spec_path, "r", encoding="utf-8") as f:
        content = f.read()

    # Оптимизация байткода уровня 2 (удаление docstrings и assert)
    assert "optimize=2" in content
    # Скрытие отладочных диалоговых окон
    assert "disable_windowed_traceback=True" in content
    # Исключение отладочных модулей
    assert "'pdb'" in content
    assert "'unittest'" in content
    assert "'tkinter'" in content


@pytest.mark.parametrize("with_secret", [False, True])
def test_frozen_startup_without_console(with_secret: bool) -> None:
    """Запускает точку входа без консоли и проверяет IPC gate и логирование Uvicorn."""
    script = """
import runpy
import sys
import traceback

import uvicorn

diagnostics = sys.stderr
sys.frozen = True
sys.stdout = sys.stderr = None

def start(app, *, host, port):
    assert host == "127.0.0.1"
    assert port == 8123
    uvicorn.Config(app, host=host, port=port)
    raise SystemExit(23)

uvicorn.run = start
sys.argv = ["main.py", "--port", "8123"]
try:
    runpy.run_path("main.py", run_name="__main__")
except Exception:
    traceback.print_exc(file=diagnostics)
    raise SystemExit(2)
"""
    environment = {**os.environ, "SIDECAR_IPC_SECRET": IPC_SECRET if with_secret else ""}
    process = subprocess.run(
        [sys.executable, "-c", script],
        cwd=backend_path,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert process.returncode == (23 if with_secret else 1), process.stderr


def test_local_auth_login_and_status():
    """Проверяет локальную авторизацию через BFF и получение статуса сессии."""
    from fastapi.testclient import TestClient
    import main

    client = TestClient(main.app, headers={"X-Local-Secret": IPC_SECRET})

    # 1. Проверка SSRF в server_url при логине
    res_ssrf = client.post(
        "/api/local/auth/login",
        json={"server_url": "http://192.168.1.1:8000", "password": "secret"}
    )
    assert res_ssrf.status_code == 400
    assert "SSRF protection" in res_ssrf.text

    # 2. Успешный логин с моком remote_client.login
    with patch.object(main.remote_client, "login", return_value={"status": "ok", "username": "admin", "role": "admin", "server_url": "https://remote.bank.internal"}) as mock_login:
        res_ok = client.post(
            "/api/local/auth/login",
            json={"server_url": "https://localhost:8000", "password": "secret", "otp_code": "123456"}
        )
        assert res_ok.status_code == 200
        data = res_ok.json()
        assert data["status"] == "ok"
        assert data["username"] == "admin"
        mock_login.assert_called_once()

    # 3. Проверка статуса авторизации
    with patch.object(main.remote_client, "get_session_info", return_value={"is_authenticated": True, "server_url": "https://localhost:8000", "username": "admin", "role": "admin"}):
        res_status = client.get("/api/local/auth/status")
        assert res_status.status_code == 200
        assert res_status.json()["is_authenticated"] is True

    # 4. Проверка logout
    with patch.object(main.remote_client, "logout") as mock_logout:
        res_logout = client.post("/api/local/auth/logout")
        assert res_logout.status_code == 200
        assert res_logout.json() == {"status": "ok"}
        mock_logout.assert_called_once()


def test_local_agent_endpoints_unauthorized_and_authorized():
    """Проверяет эндпоинты управления агентами и заявками через BFF."""
    from fastapi.testclient import TestClient
    import main

    client = TestClient(main.app, headers={"X-Local-Secret": IPC_SECRET})

    # 1. Запрос к агентам без авторизации возвращает 401
    with patch.object(main.remote_client, "is_authenticated", return_value=False):
        res_unauth = client.get("/api/local/agents")
        assert res_unauth.status_code == 401
        assert "not authenticated" in res_unauth.text

    # 2. Авторизованные вызовы
    with patch.object(main.remote_client, "is_authenticated", return_value=True):
        # Список агентов
        with patch.object(main.remote_client, "get_agents", return_value=[{"name": "bank", "status": "active"}]):
            res_agents = client.get("/api/local/agents")
            assert res_agents.status_code == 200
            assert res_agents.json() == [{"name": "bank", "status": "active"}]

        # Suspend
        with patch.object(main.remote_client, "suspend_agent", return_value={"status": "suspended"}):
            res_suspend = client.post("/api/local/agents/bank/suspend")
            assert res_suspend.status_code == 200
            assert res_suspend.json()["status"] == "suspended"

        # Reactivate
        with patch.object(main.remote_client, "reactivate_agent", return_value={"status": "active"}):
            res_reactivate = client.post("/api/local/agents/bank/reactivate")
            assert res_reactivate.status_code == 200
            assert res_reactivate.json()["status"] == "active"

        # Revoke
        with patch.object(main.remote_client, "revoke_agent", return_value={"status": "revoked"}):
            res_revoke = client.post("/api/local/agents/bank/revoke", json={"reason": "Compromised"})
            assert res_revoke.status_code == 200
            assert res_revoke.json()["status"] == "revoked"

        # Agent requests
        with patch.object(main.remote_client, "get_agent_requests", return_value=[{"id": 1, "agent": "invest"}]):
            res_reqs = client.get("/api/local/agent-requests")
            assert res_reqs.status_code == 200
            assert len(res_reqs.json()) == 1

        # Approve
        with patch.object(main.remote_client, "approve_agent_requests", return_value={"approved": [1]}):
            res_approve = client.post("/api/local/agent-requests/approve", json={"request_ids": [1]})
            assert res_approve.status_code == 200
            assert res_approve.json()["approved"] == [1]

        # Reject
        with patch.object(main.remote_client, "reject_agent_requests", return_value={"rejected": [1]}):
            res_reject = client.post("/api/local/agent-requests/reject", json={"request_ids": [1]})
            assert res_reject.status_code == 200
            assert res_reject.json()["rejected"] == [1]


def test_process_document_uses_session_credentials():
    """Проверяет подхват server_url, admin_token и данных Content AI из активной сессии remote_client."""
    from fastapi.testclient import TestClient
    import main
    import io

    client = TestClient(main.app, headers={"X-Local-Secret": IPC_SECRET})

    # Настраиваем сессию в remote_client
    with patch.object(main.remote_client, "server_url", "https://localhost:8000"), \
         patch.object(main.remote_client, "access_token", "header.payload.signature"), \
         patch.object(main.remote_client, "get_contentai_config", return_value={"username": "ocr_user", "password": "ocr_pass", "api_uri": "https://ocr.internal"}), \
         patch.object(main, "run_pipeline"):

        dummy_file = io.BytesIO(b"PDF document content")
        # Отправляем форму без явных server_url, admin_token и contentai_* (они подтягиваются из remote_client)
        res = client.post(
            "/api/local/process",
            data={
                "agent_name": "bank",
                "use_zero_trust": "false"  # Отключаем требование локальных сертификатов для юнит-теста
            },
            files={"file": ("test.pdf", dummy_file, "application/pdf")}
        )
        assert res.status_code == 200
        assert "job_id" in res.json()

