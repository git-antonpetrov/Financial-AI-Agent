"""Проверяет безопасность и восстановление потока приложения."""

import asyncio
import json
import os
from datetime import datetime, timedelta
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from src.admin.client.backend.app import create_app

HEADERS = {"X-Local-Secret": "unit-secret"}


@pytest.mark.parametrize(
    ("method", "url", "payload"),
    [
        ("GET", "/ipc/ready", None),
        ("GET", "/ipc/state", None),
        ("GET", "/ipc/events", None),
        ("GET", "/api/local/progress/unknown", None),
        ("GET", "/api/local/documents/registry/unknown/original", None),
        ("GET", "/api/local/monitoring/summary", None),
        ("GET", "/api/local/monitoring/logs", None),
        ("POST", "/api/local/workstation/cancel", {"model": "qwen3-vl-2b"}),
        ("POST", "/api/local/auth/mtls/probe", None),
    ],
)
def test_channels_require_secret(method: str, url: str, payload: dict | None) -> None:
    """Отклоняет запросы без секрета или с неверным X-Local-Secret до проверки аргументов."""
    with TestClient(create_app(HEADERS["X-Local-Secret"])) as client:
        for headers in ({}, {"X-Local-Secret": "wrong"}):
            response = client.request(method, url, headers=headers, json=payload)
            assert response.status_code == 403 and response.json()["code"] == "forbidden"


def test_contract_and_reset() -> None:
    """Сверяет время, ограничения курсора, безопасную ошибку и сброс после выхода."""
    app = create_app(HEADERS["X-Local-Secret"])
    app.state.remote_client.access_token = "synthetic"
    with TestClient(app, headers=HEADERS) as client:
        ready = client.get("/ipc/ready").json()
        assert ready == {"pid": os.getpid(), "version": 1, "capabilities": ["snapshot", "events"]}
        state = client.get("/ipc/state").json()
        assert state["authenticated"] and state["mtls_verified"] is None
        assert datetime.fromisoformat(state["updated_at"]).utcoffset() == timedelta(0)
        cursor = {key: state[key] for key in ("instance_id", "session_id")}
        for after in (-1, 2**63):
            assert client.get("/ipc/events", params={**cursor, "after": after}).status_code == 422
        denied = client.post("/api/local/auth/login", json={"password": {"private": 42}})
        assert denied.status_code == 422 and "private" not in denied.text
        assert denied.json()["operation_id"] and not denied.json()["retryable"]
        app.state.jobs.register("previous").finish({"status": "done"})
        active = [app.state.jobs.register(f"transfer-{i}") for i in range(4)]
        assert all(not job.cancelled.is_set() and not job.revoked for job in active)
        assert client.post("/api/local/auth/logout").status_code == 200
        assert all(job.cancelled.is_set() and job.revoked for job in active)
        assert client.get("/api/local/progress/previous").status_code == 404
        current = client.get("/ipc/state").json()
        assert not current["authenticated"] and not current["jobs"]
        assert state["session_id"] != current["session_id"]
        reset = client.get("/ipc/events", params={**cursor, "after": state["sequence"]})
        assert json.loads(reset.text.removeprefix("data: ")) == {"reset": True}


def test_two_windows_replay_and_overflow() -> None:
    """Повторяет изменение между снимком и подпиской и обнаруживает медленного читателя."""
    monitor = create_app(HEADERS["X-Local-Secret"]).state.monitor

    async def check() -> None:
        """Оставляет второе окно подключённым при закрытии первого."""
        snapshot = monitor.snapshot()
        cursor = snapshot["instance_id"], snapshot["session_id"], snapshot["sequence"]
        monitor.publish("workstation")
        first, second = monitor.events(*cursor), monitor.events(*cursor)
        assert await anext(first) == await anext(second) == monitor.snapshot()
        await first.aclose()
        monitor.publish("jobs")
        assert await anext(second) == monitor.snapshot()
        for _ in range(40):
            monitor.publish("workstation")
        assert await anext(second) == {"reset": True}
        assert await anext(monitor.events("previous", *cursor[1:])) == {"reset": True}

    asyncio.run(asyncio.wait_for(check(), timeout=3))


def test_login_interrupted_before_body() -> None:
    """Отказывает запоздалому входу, если выход состоялся во время чтения тела."""
    app = create_app(HEADERS["X-Local-Secret"])
    remote = app.state.remote_client
    remote.access_token = "synthetic"
    body = Request.body

    async def read_after_logout(request: Request) -> bytes:
        """Меняет поколение после прохода IPC, до получения реквизитов входа."""
        remote.logout()
        return await body(request)

    with (
        TestClient(app, headers=HEADERS) as client,
        patch.object(Request, "body", read_after_logout),
        patch.object(remote.session, "post") as post,
    ):
        login = {"server_url": "https://localhost", "password": "synthetic"}
        assert client.post("/api/local/auth/login", json=login).status_code == 401
        post.assert_not_called()
        assert not remote.is_authenticated()


def test_logout_after_new_login() -> None:
    """Сохраняет нового пользователя, если обработчик выхода отстал от запроса."""
    app = create_app(HEADERS["X-Local-Secret"])
    remote = app.state.remote_client
    logout = remote.logout

    def delayed_logout(**kwargs: int) -> None:
        """Завершает новый вход между проверкой IPC и очисткой сессии."""
        remote.login("https://localhost", password="synthetic")
        logout(**kwargs)

    with (
        TestClient(app, headers=HEADERS) as client,
        patch.object(remote, "logout", delayed_logout),
        patch.object(remote.session, "post") as post,
    ):
        post.return_value.status_code = 200
        post.return_value.json.return_value = {"access_token": "synthetic"}
        assert client.post("/api/local/auth/logout").status_code == 401
        assert remote.is_authenticated()
