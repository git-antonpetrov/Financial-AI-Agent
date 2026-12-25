"""Проверяет загрузку через локальный API и доставку результата."""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from src.admin.client.backend.api import uploads
from src.admin.client.backend.app import create_app
from src.admin.client.backend.documents import jobs, temporary_files

IPC_SECRET = "unit-ipc-secret"


@pytest.mark.parametrize(
    ("filename", "saved_name"),
    [
        ("reglament.pdf", "reglament.pdf"),
        ("Тарифы банка.pdf", "Тарифы банка.pdf"),
        ("../CON.pdf", "_CON.pdf"),
    ],
)
def test_upload_uses_session_and_sanitizes_filename(filename: str, saved_name: str, tmp_path: Path) -> None:
    """Проверяет безопасное имя, привязку к сессии и доставку результата через SSE."""
    app = create_app(IPC_SECRET)
    remote = app.state.remote_client
    remote._authenticated_server_url = "https://localhost:8000"
    remote.access_token = "session-token"
    identity = object()

    def upload(client, path, job_id, progress, **kwargs):
        """Возвращает наблюдаемые обработчиком данные через канал задания."""
        return {"filename": path.name, "id": job_id}

    with (
        patch.object(temporary_files, "_root", return_value=tmp_path),
        patch.object(uploads, "get_active_windows_identity", return_value=identity),
        patch.object(uploads, "create_upload_client") as create,
        patch.object(jobs, "upload", side_effect=upload),
        TestClient(app, headers={"X-Local-Secret": IPC_SECRET}) as client,
    ):
        res = client.post(
            "/api/local/process",
            data={
                "agent_name": "digital",
                "reason": "Новая редакция",
                "server_url": "https://other.invalid",
                "admin_token": "other.token.value",
            },
            files={"file": (filename, b"body", "application/pdf")},
        )
        assert res.status_code == 200
        job_id = res.json()["job_id"]
        create.assert_called_once()
        assert create.call_args.args[:3] == ("https://localhost:8000", "session-token", identity)
        assert callable(create.call_args.args[3])
        result = client.get(f"/api/local/progress/{job_id}")
        events = [json.loads(line[5:]) for line in result.text.splitlines() if line.startswith("data:")]
        assert [e["status"] for e in events] == ["receiving", "waiting", "done"]
        event = events[-1]
        assert event["result"] == {"filename": saved_name, "id": job_id}
        assert not (tmp_path / job_id).exists()


def test_progress_available_while_opening_key() -> None:
    """Проверяет доступность IPC, пока Windows готовит ключ загрузки."""
    app = create_app(IPC_SECRET)
    entered, release = Event(), Event()

    def open_key(*args: object) -> None:
        """Задерживает открытие ключа до ответа второго маршрута."""
        entered.set()
        assert release.wait(5), "Подготовка подписи заблокировала IPC"
        raise RuntimeError("Нет ключа")

    with (
        patch.object(app.state.remote_client, "upload_credentials", return_value=("https://test.invalid", "token")),
        patch.object(uploads, "get_active_windows_identity", return_value=None),
        patch.object(uploads, "create_upload_client", side_effect=open_key),
        TestClient(app, headers={"X-Local-Secret": IPC_SECRET}) as client,
        ThreadPoolExecutor(max_workers=1) as worker,
    ):
        pending = worker.submit(
            client.post, "/api/local/process", data={"agent_name": "main"}, files={"file": ("doc.txt", b"doc")}
        )
        try:
            assert entered.wait(5)
            assert client.get("/api/local/workstation/progress?model=qwen3-vl-4b").status_code == 200
        finally:
            release.set()
        assert pending.result(timeout=5).status_code == 422


def test_logout_while_opening_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Отклоняет задание прежнего пользователя после смены сеанса во время подготовки."""
    app = create_app(IPC_SECRET)
    remote = app.state.remote_client
    remote.access_token = "synthetic"
    remote._authenticated_server_url = "https://localhost"
    entered, release = Event(), Event()
    monkeypatch.setattr(temporary_files, "_root", lambda: tmp_path)

    def open_key(*args: object) -> None:
        """Задерживает создание загрузчика до отзыва сеанса."""
        entered.set()
        assert release.wait(5)

    with (
        patch.object(uploads, "get_active_windows_identity", side_effect=open_key),
        patch.object(uploads, "create_upload_client") as create,
        patch.object(jobs, "upload") as upload,
        TestClient(app, headers={"X-Local-Secret": IPC_SECRET}) as client,
        ThreadPoolExecutor(max_workers=1) as worker,
    ):
        pending = worker.submit(
            client.post, "/api/local/process", data={"agent_name": "main"}, files={"file": ("doc.txt", b"doc")}
        )
        try:
            assert entered.wait(5)
            assert client.post("/api/local/auth/logout").status_code == 200
        finally:
            release.set()
        assert pending.result(timeout=5).status_code == 401
        upload.assert_not_called()
        create.return_value.session.close.assert_called_once()
        assert not list(tmp_path.iterdir())


def test_upload_origin_fields_and_retry_conflict(tmp_path: Path) -> None:
    """Передаёт структурированное основание в задание и отклоняет повтор с другим основанием."""
    app = create_app(IPC_SECRET)
    remote = app.state.remote_client
    remote._authenticated_server_url = "https://localhost:8000"
    remote.access_token = "session-token"
    received_origins = []

    def fail_upload(client, path, job_id, progress, **kwargs):
        received_origins.append(kwargs.get("origin"))
        raise RuntimeError("temporary error")

    with (
        patch.object(temporary_files, "_root", return_value=tmp_path),
        patch.object(uploads, "get_active_windows_identity", return_value=object()),
        patch.object(uploads, "create_upload_client"),
        patch.object(jobs, "upload", side_effect=fail_upload),
        TestClient(app, headers={"X-Local-Secret": IPC_SECRET}) as client,
    ):
        res = client.post(
            "/api/local/process",
            data={
                "source_type": "agent_request",
                "request_ids": "[11, 22]",
                "operator_comment": "Загружено по заявкам",
            },
            files={"file": ("norm.pdf", b"same-content", "application/pdf")},
        )
        assert res.status_code == 200
        job_id = res.json()["job_id"]
        client.get(f"/api/local/progress/{job_id}")
        assert len(received_origins) == 1
        assert received_origins[0].source_type == "agent_request"
        assert received_origins[0].request_ids == (11, 22)
        assert received_origins[0].operator_comment == "Загружено по заявкам"

        conflict = client.post(
            "/api/local/process",
            data={
                "source_type": "manual",
                "reason": "Другое основание",
                "reason_language": "ru",
                "retry_id": job_id,
            },
            files={"file": ("norm.pdf", b"same-content", "application/pdf")},
        )
        assert conflict.status_code == 409

        bad_agent_req = client.post(
            "/api/local/process",
            data={"source_type": "agent_request", "request_ids": ""},
            files={"file": ("norm.pdf", b"same-content", "application/pdf")},
        )
        assert bad_agent_req.status_code == 422


def test_upload_accepts_max_origin_request_ids_fields(tmp_path: Path) -> None:
    """Принимает форму со 100 повторяющимися полями request_ids без отказа MultiPartParser."""
    app = create_app(IPC_SECRET)
    remote = app.state.remote_client
    remote._authenticated_server_url = "https://localhost:8000"
    remote.access_token = "session-token"
    received_origins = []

    def ok_upload(client, path, job_id, progress, **kwargs):
        received_origins.append(kwargs.get("origin"))
        return {"id": job_id}

    fields = {"source_type": "agent_request", "request_ids": [str(i) for i in range(1, 101)]}
    with (
        patch.object(temporary_files, "_root", return_value=tmp_path),
        patch.object(uploads, "get_active_windows_identity", return_value=object()),
        patch.object(uploads, "create_upload_client"),
        patch.object(jobs, "upload", side_effect=ok_upload),
        TestClient(app, headers={"X-Local-Secret": IPC_SECRET}) as client,
    ):
        res = client.post(
            "/api/local/process",
            data=fields,
            files={"file": ("bulk.pdf", b"bulk-content", "application/pdf")},
        )
        assert res.status_code == 200
        job_id = res.json()["job_id"]
        client.get(f"/api/local/progress/{job_id}")
        assert len(received_origins) == 1
        assert len(received_origins[0].request_ids) == 100
