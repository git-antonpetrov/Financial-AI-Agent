"""Проверяет постоянную очередь API с реальными дочерними процессами и временными ключами."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from tests.helpers import pg_support
import time
from typing import Any, Iterator

import pytest

from src.agent_runtime.jobs.queue import JobError, Jobs


def _execute(**params: Any) -> dict[str, Any]:
    """Имитирует блокировку, ошибку или результат графа без сети."""
    if params["message"] == "wait":
        time.sleep(60)
    if params["message"] == "fail":
        raise PermissionError("never-expose")
    if params["message"] == "model":
        return {"status": "model_error", "route": "rag"}
    return {"status": "answer", "data": params}


@contextmanager
def _running(path: Path, **options: Any) -> Iterator[Jobs]:
    """Останавливает фоновые процессы, даже если проверка завершилась ошибкой."""
    jobs = Jobs(str(path), _execute, **options)
    jobs.start()
    try:
        yield jobs
    finally:
        jobs.close()
        assert not jobs.healthy()


def _wait(jobs: Jobs, task_id: str, expected: str) -> dict[str, Any]:
    """Ожидает наблюдаемый переход задачи с ограничением времени."""
    deadline = time.monotonic() + 30
    while True:
        task = jobs.get("client", task_id)
        if task["status"] == expected:
            return task
        assert task["status"] in ("queued", "running") and time.monotonic() < deadline, task
        time.sleep(0.02)


def test_jobs_idempotency_isolation_and_encryption(tmp_path: Path) -> None:
    """Проверяет конкурентный повтор, конфликт параметров и чтение только своим клиентом."""
    path = tmp_path / "runtime.db"
    text = "private-message-001"
    with _running(path) as jobs:
        assert jobs.healthy()
        thread = jobs.create("client", "create")["thread_id"]
        assert jobs.create("client", "create") == {"thread_id": thread}
        assert jobs.create("other", "create")["thread_id"] != thread
        with pytest.raises(JobError, match="not_found"):
            jobs.submit("other", "same", thread, message=text)
        with pytest.raises(JobError, match="idempotency_conflict"):
            jobs.submit("client", "create", thread, message=text)
        with ThreadPoolExecutor(max_workers=4) as pool:
            tasks = list(pool.map(lambda _: jobs.submit("client", "same", thread, message=text), range(8)))
        task_id = tasks[0]["task_id"]
        assert {task["task_id"] for task in tasks} == {task_id}
        with pytest.raises(JobError, match="idempotency_conflict"):
            jobs.submit("client", "same", thread, message="different")
        with pytest.raises(JobError, match="idempotency_conflict"):
            jobs.create("client", "same")
        with pytest.raises(JobError, match="not_found"):
            jobs.get("other", task_id)
        with pytest.raises(JobError, match="not_found"):
            jobs.cancel("other", task_id)
        done = _wait(jobs, task_id, "succeeded")
        assert done["result"]["data"]["message"] == text
        assert text.encode() not in pg_support.dump_bytes(path)
        assert not path.exists()
    with _running(path) as jobs:
        assert jobs.submit("client", "same", thread, message=text) == done
    key = tmp_path / "runtime.db.jobs.key"
    key.write_bytes(bytes(32))
    with pytest.raises(ValueError, match="Ключ очереди"):
        Jobs(str(path), _execute).start()
    key.unlink()
    with pytest.raises(FileNotFoundError):
        Jobs(str(path), _execute).start()
    assert not key.exists()


def test_jobs_shutdown_recovery_and_limits(tmp_path: Path) -> None:
    """Не воспроизводит начатую задачу после рестарта и восстанавливает только ожидающую."""
    path = tmp_path / "state.db"
    with _running(path, workers=1, capacity=2) as jobs:
        with pytest.raises(pg_support.postgres.OperationalError):
            Jobs(str(path), _execute).start()
        first, second, third = [jobs.create("client", i)["thread_id"] for i in ("1", "2", "3")]
        running = jobs.submit("client", "run", first, message="wait")["task_id"]
        _wait(jobs, running, "running")
        with pytest.raises(JobError, match="not_cancellable"):
            jobs.cancel("client", running)
        with pytest.raises(JobError, match="thread_busy"):
            jobs.submit("client", "busy", first, message="any")
        queued = jobs.submit("client", "cancel", second, message="text")["task_id"]
        with pytest.raises(JobError, match="queue_full"):
            jobs.submit("client", "full", third, message="any")
        live = jobs.metrics()
        assert (live["running"], live["queued"], live["active_dialogs"]) == (1, 1, 2)
        assert live["authorized_api"] and live["processed"] == 0 and live["average_ms"] is None
        cancelled = jobs.cancel("client", queued)
        assert cancelled["status"] == "cancelled"
        assert jobs.cancel("client", queued) == cancelled
        decision = jobs.submit("client", "decision", second, approved=False, operation_id="op")["task_id"]
    with _running(path, enabled=False) as jobs:
        assert jobs.healthy()
        assert jobs.metrics()["authorized_api"] is False
        with pytest.raises(JobError, match="unavailable"):
            jobs.get("client", decision)
    # Воспроизводит дисковое состояние после аварии между отправкой и сохранением ответа.
    db = pg_support.connect(path)
    try:
        assert db.execute("SELECT status FROM job_tasks WHERE task_id=%s", (decision,)).fetchone() == ["queued"]
        assert db.execute("SELECT status FROM job_tasks WHERE task_id=%s", (running,)).fetchone() == ["interrupted"]
        db.execute("UPDATE job_tasks SET status='running', error=NULL WHERE task_id=%s", (running,))
        db.commit()
    finally:
        db.close()
    with _running(path) as jobs:
        assert jobs.get("client", queued) == cancelled
        interrupted = jobs.get("client", running)
        assert interrupted["status"] == "interrupted"
        assert interrupted["error"] == "reconciliation_required"
        assert jobs.submit("client", "run", first, message="wait") == interrupted
        data = _wait(jobs, decision, "succeeded")["result"]["data"]
        assert data["client_id"] == "client" and data["approved"] is False and data["operation_id"] == "op"


def test_jobs_reject_modified_payload(tmp_path: Path) -> None:
    """Отклоняет перенос шифротекста в другую задачу того же клиента без исполнения."""
    path = tmp_path / "state.db"
    with _running(path, workers=1) as jobs:
        first, second = [jobs.create("client", item)["thread_id"] for item in ("a", "b")]
        running = jobs.submit("client", "active", first, message="wait")["task_id"]
        _wait(jobs, running, "running")
        queued = jobs.submit("client", "next", second, message="text")["task_id"]
    db = pg_support.connect(path)
    try:
        db.execute(
            "UPDATE job_tasks SET status='queued', payload=(SELECT payload FROM job_tasks WHERE task_id=%s) "
            "WHERE task_id=%s",
            (queued, running),
        )
        db.execute("UPDATE job_tasks SET payload=%s WHERE task_id=%s", (b"short", queued))
        db.commit()
    finally:
        db.close()
    with _running(path) as jobs:
        for task in (running, queued):
            assert _wait(jobs, task, "failed")["error"] == "invalid_payload"
        assert jobs.healthy()


def test_jobs_error_boundary(tmp_path: Path) -> None:
    """Различает ошибку модели, отказ полномочий и таймаут, не раскрывает текст исключения."""
    path = tmp_path / "state.db"
    with _running(path) as jobs:
        first = jobs.create("client", "one")["thread_id"]
        second = jobs.create("client", "two")["thread_id"]
        for args in (
            {},
            {"message": "msg", "approved": True},
            {"approved": True},
            {"approved": 1, "operation_id": "x"},
        ):
            with pytest.raises(JobError, match="invalid_request"):
                jobs.submit("client", "invalid", first, **args)
        denied = jobs.submit("client", "fail", first, message="fail")
        model = jobs.submit("client", "error", second, message="model")
        failure = _wait(jobs, denied["task_id"], "failed")
        assert failure["error"] == "access_denied" and failure["result"] is None
        assert _wait(jobs, model["task_id"], "failed")["error"] == "model_error"
        live = jobs.metrics()
        assert live["errors"] == live["processed"] == 2
        assert live["average_ms"] > 0 and live["active_dialogs"] == 0
        rag = next(item for item in live["subgraphs"] if item["name"] == "rag")
        assert rag["errors"] == rag["processed"] == 1 and rag["average_ms"] > 0
    with _running(path, timeout=0.2) as jobs:
        task = jobs.submit("client", "slow", first, message="wait")
        assert _wait(jobs, task["task_id"], "interrupted")["error"] == "execution_timeout"
        assert jobs.healthy()
