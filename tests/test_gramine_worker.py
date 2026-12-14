"""Проверяет изоляцию контекста и потерю долгоживущего дочернего процесса."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from contextvars import ContextVar
import json
from pathlib import Path
from threading import Event
import time
from typing import Any
from unittest.mock import Mock
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from src.agent_runtime import service
from src.agent_runtime.jobs import JobError, Jobs
from src.agent_runtime.jobs_worker import GramineWorker
from tests import pg_support
from tests.test_agent_runtime_service import _DIALOGS, _signed, issuer as issuer

_OWNER = ContextVar("owner", default=None)


def _execute(client_id: str, message: str, **params: Any) -> dict[str, Any]:
    """Имитирует ошибку после установки контекста клиента или долгую операцию."""
    previous = _OWNER.get()
    _OWNER.set(client_id)
    if message == "wait":
        time.sleep(30)
    if message == "deny":
        raise PermissionError
    return {"status": "answer", "previous": previous, "client": client_id}


def test_isolated_context() -> None:
    """Не передаёт данные предыдущего запроса даже после отказа в том же процессе."""
    with closing(GramineWorker(_execute)) as worker:
        stop = Event()
        for client in ("alice", "bob"):
            status, _, raw = worker.run({"client_id": client, "message": "ok"}, 5, stop)
            assert status == "succeeded" and raw
            assert json.loads(raw) == {"status": "answer", "previous": None, "client": client}
            assert worker.run({"client_id": client, "message": "deny"}, 5, stop) == ("failed", "access_denied", None)
        assert worker.alive()


def test_five_signed_owners(issuer: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет пять одновременных владельцев одной очереди с одинаковыми ключами повторов."""
    monkeypatch.setenv("AGENT_RUNTIME_TRANSPORT", "loopback")
    create_id, submit_id = str(uuid4()), str(uuid4())
    body = b'{"message":"ok"}'
    owners = [f"client-{i}" for i in range(5)]
    with closing(GramineWorker(_execute)) as worker, TestClient(service._create_app(worker)) as client:

        def submit(owner: str) -> tuple[str, str]:
            """Создаёт диалог и передаёт подписанное сообщение от имени одного владельца."""
            headers = _signed(issuer, sub=owner, request_id=create_id)
            response = client.post(_DIALOGS, headers=headers)
            assert response.status_code == 201
            thread = response.json()["thread_id"]
            path = f"{_DIALOGS}/{thread}/messages"
            headers = _signed(issuer, path, "messages:send", body, sub=owner, request_id=submit_id)
            receipt = client.post(path, headers=headers, content=body)
            assert receipt.status_code == 202
            return thread, receipt.json()["task_id"]

        with ThreadPoolExecutor(max_workers=5) as pool:
            tickets = list(pool.map(submit, owners))
        assert len({thread for thread, _ in tickets}) == len({task for _, task in tickets}) == 5
        deadline = time.monotonic() + 10
        for index, (thread, task) in enumerate(tickets):
            owner, other = owners[index], owners[index - 1]
            path = f"/v1/tasks/{task}"
            while True:
                response = client.get(path, headers=_signed(issuer, path, "tasks:read", sub=owner))
                assert response.status_code == 200
                result = response.json()
                if result["status"] == "succeeded":
                    break
                assert result["status"] in {"running", "queued"} and time.monotonic() < deadline
                time.sleep(0.02)
            assert result["thread_id"] == thread
            assert result["result"] == {"status": "answer", "previous": None, "client": owner}
            read = client.get(path, headers=_signed(issuer, path, "tasks:read", sub=other))
            path = f"{_DIALOGS}/{thread}/messages"
            headers = _signed(issuer, path, "messages:send", body, sub=other)
            write = client.post(path, headers=headers, content=body)
            assert read.status_code == write.status_code == 404
            assert read.json() == write.json() == {"detail": "not_found"}
        assert worker.alive()


def test_worker_timeout_requires_restart(tmp_path: Path) -> None:
    """Прерывает процесс при таймауте и сохраняет отказ без повторной отправки."""
    path = str(tmp_path / "runtime")
    with closing(GramineWorker(_execute)) as worker:
        with closing(Jobs(path, _execute, workers=1, timeout=0.3, process=worker)) as jobs:
            jobs.start()
            thread = jobs.create("client", "start")["thread_id"]
            task = jobs.submit("client", "request", thread, message="wait")
            deadline = time.monotonic() + 8
            while not jobs.failed and time.monotonic() < deadline:
                time.sleep(0.05)
            assert jobs.failed and not worker.alive()
            with pytest.raises(JobError, match="unavailable"):
                jobs.create("client", "next")
    with closing(Jobs(path, _execute)) as restored:
        restored.start()
        saved = restored.get("client", task["task_id"])
        assert saved["status"] == "interrupted" and saved["error"] == "execution_timeout"
        assert restored.submit("client", "request", thread, message="wait") == saved


@pytest.mark.parametrize("before_submission", [True, False])
def test_idle_failure_preserves_queue(tmp_path: Path, before_submission: bool) -> None:
    """Отказывает после потери PAL и не стирает входные данные ожидающего задания."""
    path = str(tmp_path / "runtime")
    worker = Mock(spec=GramineWorker)
    worker.alive.return_value = True
    with closing(Jobs(path, _execute, workers=1, process=worker)) as jobs:
        jobs.start()
        thread = jobs.create("client", "start")["thread_id"]
        assert jobs.healthy()
        # Удерживает захват задания до воспроизведения сбоя после проверки здоровья.
        with jobs._condition:
            if before_submission:
                worker.alive.return_value = False
                with pytest.raises(JobError, match="unavailable"):
                    jobs.submit("client", "request", thread, message="ok")
            else:
                task = jobs.submit("client", "request", thread, message="ok")
                worker.alive.return_value = False
        assert jobs._failed.wait(3)
        worker.run.assert_not_called()
    with closing(pg_support.connect(path)) as db:
        rows = db.execute("SELECT task_id, status, payload IS NOT NULL FROM job_tasks").fetchall()
        assert rows == ([] if before_submission else [[task["task_id"], "queued", True]])
