"""Проверяет завершение заданий при ошибке передачи, санитацию имён и опрос реестра."""

import asyncio
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pytest
import requests
from fastapi.testclient import TestClient

from src.admin.client.backend.documents import temporary_files
from src.admin.client.backend.documents.jobs import DocumentJobs


def test_failed_transfer_cleans_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Скрывает детали сбоя передачи, удаляет файл и завершает SSE без повторной загрузки."""
    import json

    from requests import Session

    from src.admin.client.backend.api import uploads
    from src.admin.client.backend.app import create_app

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
        assert [e["status"] for e in events[:3]] == ["receiving", "waiting", "processing"]
        assert events[-1]["status"] == "error"
        assert "internal details" not in stream.text
        assert ipc.get(progress).text == stream.text
        transfer.upload.assert_called_once()
        assert not list(incoming.iterdir())


@pytest.mark.parametrize(
    ("raw_name", "expected"),
    [
        ("a" * 119 + " tail", "a" * 119),
        ("a" * 118 + "  tail", "a" * 118),
        ("a" * 119 + ". b.txt", "a" * 119 + ".txt"),
        ("a" * 119 + " .", "a" * 119),
    ],
)
def test_safe_name_strips_trailing_space_and_dot_after_truncation(raw_name: str, expected: str) -> None:
    """Удаляет завершающие пробелы и точки, возникающие после обрезки длинного имени до 120 байт."""
    result = temporary_files._safe_name(raw_name)
    assert result == expected
    assert not result.endswith((" ", "."))


def test_watch_404_marks_unknown_immediately(monkeypatch: pytest.MonkeyPatch) -> None:
    """Завершает опрос статусом unknown сразу при HTTP 404 без повторных попыток."""
    jobs = DocumentJobs()
    job = jobs.register("job-404")
    response = requests.Response()
    response.status_code = 404
    calls = 0

    def fail_404(revision: str, generation: int) -> dict:
        nonlocal calls
        calls += 1
        raise requests.HTTPError("404 Not Found", response=response)

    monkeypatch.setattr(jobs, "_revision", fail_404)
    asyncio.run(jobs._watch(job, {"revision_id": "rev-404"}, generation=1))
    assert calls == 1
    assert job.status == "unknown"
    assert job.finished_at is not None


def test_watch_failed_status_marks_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Переводит задание в статус error, когда серверная обработка завершилась с failed."""
    jobs = DocumentJobs()
    job = jobs.register("job-failed")

    def return_failed(revision: str, generation: int) -> dict:
        return {"status": "failed", "stage": "paddle", "publication": "blocked"}

    monkeypatch.setattr(jobs, "_revision", return_failed)
    asyncio.run(jobs._watch(job, {"revision_id": "rev-fail"}, generation=1))
    assert job.status == "error"
    assert job.finished_at is not None
    assert job.events[-1]["message"] == "Ошибка обработки"
    assert job.events[-1]["result"]["server_status"] == "failed"
    assert job.events[-1]["result"]["stage"] == "paddle"
    assert job.events[-1]["result"]["publication_status"] == "blocked"
