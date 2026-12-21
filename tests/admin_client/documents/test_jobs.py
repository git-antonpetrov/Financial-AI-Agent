"""Проверяет завершение заданий при ошибке передачи."""

from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient


def test_failed_transfer_cleans_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Скрывает детали сбоя передачи, удаляет файл и завершает SSE без повторной загрузки."""
    import json

    from requests import Session

    from src.admin.client.backend.api import uploads
    from src.admin.client.backend.app import create_app
    from src.admin.client.backend.documents import temporary_files

    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path / "station"))
    incoming = tmp_path / "incoming"
    monkeypatch.setattr(temporary_files, "_root", lambda: incoming)
    remote = Mock()
    remote.public_identity.return_value = (1, True, "admin", "admin")
    remote.upload_credentials.return_value = ("https://test.invalid", "synthetic")
    transfer = Mock(session=Session())
    transfer.upload.side_effect = ConnectionError("internal details")
    monkeypatch.setattr(uploads, "get_active_windows_identity", Mock())
    monkeypatch.setattr(uploads, "create_upload_client", Mock(return_value=transfer))
    secret = str(uuid4())
    with TestClient(create_app(secret, remote_client=remote), headers={"X-Local-Secret": secret}) as ipc:
        response = ipc.post(
            "/api/local/process",
            data={"agent_name": "bank"},
            files={"file": ("input.txt", b"test document", "text/plain")},
        )
        assert response.status_code == 200
        progress = "/api/local/progress/" + response.json()["job_id"]
        stream = ipc.get(progress)
        assert stream.status_code == 200
        events = [json.loads(line[5:]) for line in stream.text.splitlines() if line.startswith("data:")]
        assert events[0]["status"] == "processing"
        assert events[-1]["status"] == "error"
        assert "internal details" not in stream.text
        assert ipc.get(progress).text == stream.text
        transfer.upload.assert_called_once()
        assert not list(incoming.iterdir())
