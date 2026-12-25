"""Проверяет серверный лимит при передаче задания между независимыми ролями."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from threading import Barrier
import os
from uuid import uuid4

import psycopg2
import pytest

from src.admin.servers.rag.workers.shared.document_slots import candidate, claim, finish
from src.admin.servers.shared.documents.registry import Registry
from tests.document_processing.test_document_registry import registry_sessions, _register, _save  # noqa: F401


def _queued(admin):
    upload, rev, doc = (str(uuid4()) for _ in range(3))
    _register(admin, doc, rev)
    with admin.db, admin.db.cursor() as cur:
        cur.execute(
            """INSERT INTO document_registry.uploads
            (upload_id,receipt_id,owner_hash,encrypted_manifest,document_id,revision_id,status,queued_at)
            VALUES (%s,%s,'owner','test',%s,%s,'queued',now())""",
            (upload, str(uuid4()), doc, rev),
        )
    return upload


def _db(database, role=None):
    db = psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)
    if role:
        with db, db.cursor() as cur:
            cur.execute(f"SET ROLE {role}")
    return db


def test_handoff(registry_sessions, monkeypatch):  # noqa: F811
    """Авария, снижение лимита и передача в индексатор не создают лишних мест."""
    sessions, key, roles, database = registry_sessions
    admin = Registry(sessions[0], key)
    vector = sessions[1]
    first, second, third = (_queued(admin) for _ in range(3))
    with closing(_db(database)) as root, closing(_db(database, roles["document_app"])) as worker:
        assert candidate(worker) == first
        task = claim(worker, first)
        assert task
        with root, root.cursor() as cur:
            cur.execute("UPDATE document_registry.uploads SET lease_until=now() WHERE upload_id=%s", (first,))
        assert not claim(sessions[3], first)
        assert not claim(sessions[3], second)
        with root, root.cursor() as cur:
            cur.execute("UPDATE document_registry.worker_settings SET file_limit=2")
        with closing(_db(database, roles["document_app"])) as other:
            extra = claim(other, third)
            assert extra
            with root, root.cursor() as cur:
                cur.execute("UPDATE document_registry.worker_settings SET file_limit=1")
            assert not claim(sessions[3], second)
            finish(other, extra, "wait")
    with closing(_db(database, roles["document_app"])) as worker:
        retry = claim(worker, first)
        assert retry and retry.generation == task.generation
        with pytest.raises(RuntimeError):
            finish(worker, task, "retry")
        rev = Registry(worker, key).original(retry.revision)
        result = _save(Registry(worker, key), rev.document_id, retry.revision)
        finish(worker, retry, "index", result)
        assert not claim(vector)
    assert not claim(sessions[3], second)
    with closing(_db(database, roles["vector_app"])) as index:
        job = claim(index)
        assert job.result == result
        registry = Registry(index, key)
        generation, _ = registry.start_index(job.revision)
        registry.finish_index(generation, True)
    monkeypatch.setenv("DOCUMENT_MAX_ATTEMPTS", "1")
    with closing(_db(database)) as root, root, root.cursor() as cur:
        cur.execute("UPDATE document_registry.uploads SET lease_until=now() WHERE upload_id=%s", (first,))
    with closing(_db(database, roles["vector_app"])) as index:
        assert claim(index) is None
    with admin.db, admin.db.cursor() as cur:
        cur.execute("SELECT status FROM document_registry.uploads WHERE upload_id=%s", (first,))
        assert cur.fetchone() == ("completed",)
    assert claim(sessions[3], second)
    assert not claim(vector, third)


def test_retries(registry_sessions, monkeypatch):  # noqa: F811
    """Ожидание ресурсов не расходует повторы, авария списывает попытку."""
    monkeypatch.setenv("DOCUMENT_MAX_ATTEMPTS", "1")
    sessions, key, roles, database = registry_sessions
    upload = _queued(Registry(sessions[0], key))
    for outcome in ("wait", "retry"):
        with closing(_db(database, roles["document_app"])) as worker:
            job = claim(worker, upload)
            assert job
            finish(worker, job, outcome)
        with closing(_db(database)) as root, root, root.cursor() as cur:
            cur.execute("SELECT status,slot FROM document_registry.uploads WHERE upload_id=%s", (upload,))
            assert cur.fetchone() == ("queued", None)
            cur.execute("UPDATE document_registry.uploads SET retry_at=now()")
    assert not claim(sessions[3], upload)
    with sessions[0], sessions[0].cursor() as cur:
        cur.execute("SELECT status,slot FROM document_registry.uploads")
        assert cur.fetchone() == ("failed", None)


def test_ten_uploads_share_two_places(registry_sessions) -> None:  # noqa: F811
    """Десять загрузок делят два места между независимыми сеансами обработчиков."""
    sessions, key, roles, database = registry_sessions
    admin = Registry(sessions[0], key)
    pending = {_queued(admin) for _ in range(10)}
    with closing(_db(database)) as root, root, root.cursor() as cur:
        cur.execute("UPDATE document_registry.worker_settings SET file_limit=2")

    def compete(upload: str):
        barrier.wait(timeout=15)
        return claim(workers[upload], upload)

    with ThreadPoolExecutor(max_workers=len(pending)) as pool:
        for _ in range(5):
            with ExitStack() as stack:
                workers = {
                    upload: stack.enter_context(closing(_db(database, roles["document_app"])))
                    for upload in pending
                }
                barrier = Barrier(len(pending))
                jobs = [job for job in pool.map(compete, pending) if job]
                assert len(jobs) == 2
                for job in jobs:
                    finish(workers[job.upload], job, "completed")
                    pending.remove(job.upload)
    assert not pending


def test_candidate_skips_locked_slot_head_of_line(registry_sessions) -> None:  # noqa: F811
    """Исключает задание с удерживаемой сеансовой блокировкой слота, не блокируя очередь."""
    sessions, key, roles, database = registry_sessions
    admin = Registry(sessions[0], key)
    first, second = _queued(admin), _queued(admin)
    with closing(_db(database)) as root, root, root.cursor() as cur:
        cur.execute("UPDATE document_registry.worker_settings SET file_limit=2")
    with closing(_db(database, roles["document_app"])) as holder, closing(_db(database, roles["document_app"])) as other:
        job = claim(holder, first)
        assert job is not None
        with closing(_db(database)) as root, root, root.cursor() as cur:
            cur.execute("UPDATE document_registry.uploads SET lease_until=now()-interval '1 second' WHERE upload_id=%s", (first,))
        assert candidate(other) == second
    with closing(_db(database, roles["document_app"])) as other:
        assert candidate(other) == first


def test_force_reindex_propagates_and_resets_on_complete(registry_sessions) -> None:  # noqa: F811
    """Передаёт флаг force_reindex в Job и сбрасывает его при завершении задания."""
    sessions, key, roles, database = registry_sessions
    admin = Registry(sessions[0], key)
    upload = _queued(admin)
    with admin.db, admin.db.cursor() as cur:
        cur.execute("UPDATE document_registry.uploads SET force_reindex=true WHERE upload_id=%s", (upload,))
    with closing(_db(database, roles["document_app"])) as worker:
        job = claim(worker, upload)
        assert job is not None and job.force_reindex is True
        finish(worker, job, "completed")
    with admin.db, admin.db.cursor() as cur:
        cur.execute("SELECT status, force_reindex FROM document_registry.uploads WHERE upload_id=%s", (upload,))
        assert cur.fetchone() == ("completed", False)
