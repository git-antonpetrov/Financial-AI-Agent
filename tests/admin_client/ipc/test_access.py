"""Проверяет защиту локальных запросов и передачу событий."""

import json

import pytest

from src.admin.client.backend.app import create_app

IPC_SECRET = "unit-ipc-secret"


@pytest.mark.parametrize("terminal", ["completed", "done", "skipped", "error"])
def test_progress_stream_with_header_only(terminal):
    """Проверяет передачу событий и повторное чтение на штатном маршруте SSE."""
    app = create_app(IPC_SECRET)
    from fastapi.testclient import TestClient

    events = [{"status": "processing", "message": "Файл"}, {"status": terminal, "message": "Result"}]
    job = "test-local-progress"
    record = app.state.jobs.register(job)
    record.publish(events[0])
    record.finish(events[1])
    with TestClient(app) as client:
        url = f"/api/local/progress/{job}"
        assert client.get(url, params={"secret": IPC_SECRET}).status_code == 403
        response = client.get(url, headers={"X-Local-Secret": IPC_SECRET})
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        assert [json.loads(line[5:]) for line in response.text.splitlines() if line.startswith("data:")] == events
        assert client.get(url, headers={"X-Local-Secret": IPC_SECRET}).text == response.text
        app.state.jobs.discard(job)
        assert client.get(url, headers={"X-Local-Secret": IPC_SECRET}).status_code == 404


def test_ipc_security_guard_enforces_secret():
    """Проверяет отклонение запросов без токена рукопожатия или с неверным токеном."""
    from fastapi.testclient import TestClient

    test_secret = "test-crypto-ipc-secret-123456"
    with TestClient(create_app(test_secret)) as client:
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


@pytest.mark.parametrize("origin", ["https://example.invalid", "tauri://localhost", "http://localhost:5173"])
def test_ipc_security_guard_rejects_unauthorized_origin(origin: str) -> None:
    """Проверяет блокировку запросов с недоверенным Origin."""
    from fastapi.testclient import TestClient

    app = create_app(IPC_SECRET)

    client = TestClient(app, headers={"X-Local-Secret": IPC_SECRET})
    res_bad_origin = client.get("/api/local/progress/dummy-job", headers={"Origin": origin})
    assert res_bad_origin.status_code == 403
    assert "Forbidden: Invalid origin" in res_bad_origin.text
