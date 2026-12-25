"""Проверяет очередь через IPC без доступа к ключам и внешней сети."""

import asyncio
import json
from pathlib import Path
from threading import Event, Lock
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
import requests
from fastapi.testclient import TestClient

from src.admin.client.backend.api import uploads
from src.admin.client.backend.app import create_app
from src.admin.client.backend.documents import jobs, pipeline, temporary_files
from src.admin.client.backend.workstation import settings


@pytest.fixture
def queue(monkeypatch, tmp_path):
    """Подменяет подпись и серверный транспорт, сохраняя реальный диспетчер и поток SSE."""
    remote = Mock()
    remote.public_identity.return_value = (2, True, "admin", "operator")
    remote.upload_credentials.return_value = ("https://test.invalid", "synthetic")
    app = create_app("local", remote_client=remote)
    clients = []

    def client(*args):
        transfer = Mock(session=requests.Session(), active_upload_id=None)
        transfer.session.close = Mock(wraps=transfer.session.close)
        clients.append(transfer)
        return transfer

    monkeypatch.setattr(temporary_files, "_root", lambda: tmp_path / "incoming")
    monkeypatch.setattr(uploads, "_prepare_upload_client", client)
    with TestClient(app, headers={"X-Local-Secret": "local"}) as ipc:
        yield ipc, clients
    assert not app.state.jobs.reservations
    assert all(item.session.close.call_count == 1 for item in clients)
    assert not list((tmp_path / "incoming").glob("*"))


def _submit(ipc, content=b"sample", **fields):
    return ipc.post(
        "/api/local/process",
        data={"agent_name": "main", **fields},
        files={"file": ("Тарифы.txt", content, "text/plain")},
    )


def _events(ipc, job):
    response = ipc.get("/api/local/progress/" + job)
    assert response.status_code == 200
    return [json.loads(line[5:]) for line in response.text.splitlines() if line.startswith("data:")]


@pytest.mark.parametrize("location", ["local", "server"])
def test_ten_jobs_with_independent_limits(queue, monkeypatch, location):
    """Первый пакет передач удерживается до насыщения, локальная обработка продолжает работу."""
    ipc, clients = queue
    settings.save(settings.root_path(), location, "qwen3-vl-2b", 1, transfer_limit=3)
    lock = Lock()
    saturated, release, processed = Event(), Event(), Event()
    active = {"local": 0, "transfer": 0}
    peak = active.copy()
    processed_count = 0

    def enter(resource):
        with lock:
            active[resource] += 1
            peak[resource] = max(peak[resource], active[resource])

    def process(*args, **kwargs):
        nonlocal processed_count
        enter("local")
        with lock:
            processed_count += 1
            if processed_count == 10:
                processed.set()
            active["local"] -= 1
        return None

    def send(source, *, upload_id, on_receipt, **kwargs):
        enter("transfer")
        if active["transfer"] == 3:
            saturated.set()
        assert release.wait(10)
        on_receipt()
        with lock:
            active["transfer"] -= 1
        return SimpleNamespace(status="accepted", revision_id=str(uuid4()), upload_id=upload_id, route="RAW")

    def revision(revision, generation):
        assert generation == 2
        return {"status": "completed", "stage": "indexed", "publication": "unpublished"}

    monkeypatch.setattr(pipeline, "process", process)
    monkeypatch.setattr(ipc.app.state.jobs, "_revision", revision)
    original = uploads._prepare_upload_client

    def prepare(*args):
        client = original(*args)
        client.upload.side_effect = send
        return client

    monkeypatch.setattr(uploads, "_prepare_upload_client", prepare)
    try:
        ids = [_submit(ipc).json()["job_id"] for _ in range(10)]
        assert len(set(ids)) == 10
        assert saturated.wait(5)
        if location == "local":
            assert processed.wait(5)
        assert peak == {"local": int(location == "local"), "transfer": 3}
        assert ipc.post(f"/api/local/jobs/{ids[0]}/cancel").status_code == 200
        assert ipc.post(f"/api/local/jobs/{ids[-1]}/cancel").status_code == 200
    finally:
        release.set()
    results = [_events(ipc, key) for key in ids]
    assert results[-1][-1]["status"] == "cancelled"
    for events in results[:-1]:
        assert events[-1]["status"] == "completed"
        assert events[-1]["result"]["publication_status"] == "unpublished"
        assert {"receipt", "server_processing", "transferring"} <= {event["status"] for event in events}
    assert peak["transfer"] == 3
    assert sum(c.upload.call_count for c in clients) == 9


def test_logout_revokes_four_transfers_without_starting_next(queue, monkeypatch) -> None:
    """Отзывает задания при выходе и не передаёт пятый файл после завершения активных запросов."""
    ipc, clients = queue
    settings.save(settings.root_path(), "server", "qwen3-vl-2b", 1, transfer_limit=4)
    remote = ipc.app.state.remote_client
    saturated, release = Event(), Event()
    lock = Lock()
    started = []
    original = uploads._prepare_upload_client

    def logout(*, expected_generation: int) -> None:
        """Меняет поколение сеанса при успешном выходе."""
        remote.public_identity.return_value = (expected_generation + 1, False, None, None)

    def send(source, *, upload_id, **kwargs):
        """Удерживает занятый слот до ответа сервера после выхода."""
        with lock:
            started.append(upload_id)
            if len(started) == 4:
                saturated.set()
        if not release.wait(10):
            raise requests.Timeout
        return SimpleNamespace(status="accepted", revision_id=str(uuid4()), upload_id=upload_id, route="RAW")

    def prepare(*args):
        """Подменяет сетевой запрос каждого клиента передачи."""
        client = original(*args)
        client.upload.side_effect = send
        return client

    remote.logout.side_effect = logout
    monkeypatch.setattr(uploads, "_prepare_upload_client", prepare)
    try:
        ids = [_submit(ipc).json()["job_id"] for _ in range(4)]
        assert saturated.wait(5)
        ids.append(_submit(ipc).json()["job_id"])
        pending = [ipc.app.state.jobs.get(key) for key in ids]
        assert all(not job.cancelled.is_set() for job in pending)
        assert not pending[-1].transmitted
        assert ipc.post("/api/local/auth/logout").status_code == 200
        assert not ipc.get("/ipc/state").json()["jobs"]
        assert all(job.revoked and job.cancelled.is_set() for job in pending)
    finally:
        release.set()

    async def drain() -> None:
        """Дожидается освобождения слотов и закрытия всех сетевых сессий."""
        await asyncio.wait_for(asyncio.gather(*ipc.app.state.jobs._tasks), timeout=5)

    ipc.portal.call(drain)
    assert sorted(started) == sorted(ids[:4])
    assert all(client.session.close.called for client in clients)
    assert not ipc.get("/ipc/state").json()["jobs"]


def test_retries_validate_original_and_keep_remote_identifier(queue, monkeypatch):
    """До отправки маркер не нужен, при потере ответов сохраняется первый удалённый ID."""
    ipc, _ = queue
    calls = []

    def upload(client, source, job_id, progress, *, transfer, retry_id, new_upload, cancelled, origin=None):
        calls.append((job_id, retry_id))
        if len(calls) == 1:
            raise ValueError("local failure")
        with transfer():
            client.active_upload_id = retry_id or job_id
            raise requests.Timeout

    monkeypatch.setattr(jobs, "upload", upload)
    first = _submit(ipc).json()["job_id"]
    assert _events(ipc, first)[-1]["status"] == "error"
    assert _submit(ipc, b"other", retry_id=first).status_code == 409
    previous = first
    for _ in range(3):
        previous = _submit(ipc, retry_id=previous).json()["job_id"]
        assert _events(ipc, previous)[-1]["status"] == "error"
    assert [retry for _, retry in calls] == [None, None, calls[1][0], calls[1][0]]


def test_storage_errors_are_bounded(queue, monkeypatch):
    """Контролирует реальные байты файла, общий бюджет, число заданий и отказ диска."""
    ipc, _ = queue
    assert _submit(ipc, b"").status_code == 422
    monkeypatch.setattr(temporary_files, "MAX_BYTES", 6)
    assert _submit(ipc, b"1234567").status_code == 413
    assert _submit(ipc, b"0" * 70000).status_code == 413
    with monkeypatch.context() as small:
        small.setattr(jobs, "MAX_QUEUE_BYTES", 5)
        assert _submit(ipc).status_code == 429
    manager = ipc.app.state.jobs
    for _ in range(128):
        manager.reserve(str(uuid4()))
    assert _submit(ipc).status_code == 429
    manager.reservations.clear()
    manager.revoke()

    async def no_space(*args):
        raise OSError("disk")

    monkeypatch.setattr(temporary_files, "save", no_space)
    assert _submit(ipc).status_code == 507


def test_interrupted_and_long_names(tmp_path: Path, monkeypatch):
    """Сохраняет расширение длинного имени и убирает частично записанный файл при отмене."""
    monkeypatch.setattr(temporary_files, "_root", lambda: tmp_path)

    class Source:
        filename = "Папка/" + "Счёт" * 200 + ".txt"
        sent = False

        async def read(self, size):
            if self.sent:
                raise asyncio.CancelledError
            self.sent = True
            return b"partial"

    assert temporary_files._safe_name(Source.filename).endswith(".txt")
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(temporary_files.save(Source()))
    assert not list(tmp_path.iterdir())


def test_transfer_limit_changes_without_stopping_active_jobs(queue, monkeypatch):
    """При снижении начатые файлы продолжаются, повышение допускает следующего."""
    ipc, _ = queue
    entered = [Event() for _ in range(3)]
    release = [Event() for _ in range(3)]

    def limit(value):
        result = ipc.post("/api/local/workstation", json={"action": "save", "transfer_limit": value})
        assert result.status_code == 200
        assert result.json()["limits"]["transfer"] == {
            "value": value,
            "min": 1,
            "max": 32,
            "unit": "files",
            "editable": True,
        }

    def upload(client, source, job_id, progress, *, transfer, **kwargs):
        index = int(source.read_text())
        with transfer():
            entered[index].set()
            assert release[index].wait(8)
        return {"upload_id": job_id}

    monkeypatch.setattr(jobs, "upload", upload)
    try:
        limit(2)
        ids = []
        for i in range(2):
            ids.append(_submit(ipc, str(i).encode()).json()["job_id"])
            assert entered[i].wait(4)
        limit(1)
        ids.append(_submit(ipc, b"2").json()["job_id"])
        release[0].set()
        assert _events(ipc, ids[0])[-1]["status"] == "done"
        assert not entered[2].wait(0.3)
        limit(2)
        assert entered[2].wait(4)
    finally:
        for signal in release:
            signal.set()
    assert all(_events(ipc, key)[-1]["status"] == "done" for key in ids)


def test_busy_slot_waits_before_transfer(queue, monkeypatch):
    """Занятость станции возвращает операцию в ожидание без повторной передачи."""
    ipc, _ = queue
    attempts = 0

    def upload(client, source, job_id, progress, *, transfer, **kwargs):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise BlockingIOError
        with transfer():
            return {"upload_id": job_id}

    monkeypatch.setattr(jobs, "upload", upload)
    key = _submit(ipc).json()["job_id"]
    history = _events(ipc, key)
    assert attempts == 2
    assert sum(e["status"] == "transferring" for e in history) == 1
    assert any(e["message"] == "Обработчик занят" for e in history)
    assert history[-1]["status"] == "done"


def test_scheduler_cancel_unblocks_head_of_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Отмена задания в голове очереди немедленно пропускает следующее задание без блокировки."""
    from concurrent.futures import ThreadPoolExecutor

    from src.admin.client.backend.documents.queue.scheduler import Scheduler
    from src.admin.client.backend.documents.queue.state import DocumentJob

    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path))
    settings.save(tmp_path, "local", "qwen3-vl-2b", 1, transfer_limit=1)
    scheduler = Scheduler()
    first = DocumentJob(lambda _: None)
    second = DocumentJob(lambda _: None)
    scheduler.enqueue(first)
    scheduler.enqueue(second)
    first.cancelled.set()
    scheduler.cancel(first)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(scheduler.begin, second)
        future.result(timeout=2)
    scheduler.release(second)


def test_temporary_files_root_is_inside_workstation_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Хранит временные загрузки внутри приватного каталога рабочей станции, а не в общем TEMP."""
    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path / "station"))
    assert temporary_files._root() == (tmp_path / "station").resolve() / "temp_uploads"
