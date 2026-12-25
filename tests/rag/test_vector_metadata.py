"""Проверяет метку работоспособности индексатора."""

from unittest.mock import MagicMock

import pytest


def test_progress_heartbeat(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет путь метки здоровья и обработку отказа tmpfs без потери задания."""
    from src.admin.servers.rag.workers.vectors import worker

    path = MagicMock()
    monkeypatch.setattr(worker, "Path", path)
    worker._record_progress()
    path.assert_called_once_with("/run/vector-health/progress")
    path.return_value.touch.assert_called_once_with()
    path.return_value.touch.side_effect = OSError
    worker._record_progress()


def test_reindex_deletes_superseded_collection_and_isolates_rollback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Удаляет устаревшую коллекцию после публикации и изолирует шаги отката при сбое."""
    from types import SimpleNamespace
    from uuid import uuid4

    from src.admin.document_processing import Block
    from src.admin.servers.rag.workers.vectors import reindex as mod

    rev_id = str(uuid4())
    doc_id = str(uuid4())
    old_gen = str(uuid4())
    new_gen = str(uuid4())
    res_id = str(uuid4())

    cursor = MagicMock()
    cursor.__enter__.return_value = cursor
    cursor.fetchone.return_value = (False,)
    cursor.__iter__.return_value = iter([])

    db = MagicMock()
    db.__enter__.return_value = db
    db.cursor.return_value = cursor

    registry = MagicMock()
    registry.db = db
    registry.original.return_value = SimpleNamespace(document_id=doc_id, revision_id=rev_id)
    registry.published.return_value = old_gen
    registry.start_index.return_value = (new_gen, res_id)

    store = MagicMock()
    store.registry = registry
    store.read.side_effect = lambda _r, _res, spool: spool(
        Block(block_id="b1", reading_order=0, page_number=1, raw_text="текст", corrected_text="текст")
    )

    shared = MagicMock()
    shared.get.side_effect = lambda ids, include: {"ids": ids, "metadatas": [{"generation_id": new_gen, "position": 0}]}
    collection = MagicMock()
    collection.count.return_value = 1
    collection.get.side_effect = lambda ids, include: {
        "ids": ids,
        "metadatas": [
            {
                "document_id": doc_id,
                "revision_id": rev_id,
                "result_id": res_id,
                "generation_id": new_gen,
                "section_id": mod.sha256(b"b1").hexdigest(),
                "chunk_id": ids[0],
                "page_start": 1,
                "page_end": 1,
            }
        ],
    }

    client = MagicMock()
    client.get_or_create_collection.return_value = shared
    client.create_collection.return_value = collection

    chunk = SimpleNamespace(
        block=Block(block_id="b1", reading_order=0, page_number=1, raw_text="текст", corrected_text="текст"),
        search="текст",
        path="",
    )
    monkeypatch.setattr(mod, "stage_stream", lambda _reg, _gen, _blocks: [chunk])

    published = mod.reindex(client, store, rev_id, lambda texts: [[0.1, 0.2] for _ in texts])
    assert published == new_gen
    shared.delete.assert_called_once_with(where={"generation_id": old_gen})
    client.delete_collection.assert_called_once_with(name=mod.collection_name(old_gen))

    # Проверяем независимость шагов отката: сбой finish_index и shared.delete не мешает delete_collection.
    client.reset_mock()
    shared.reset_mock()
    registry.finish_index.side_effect = RuntimeError("db down")
    shared.delete.side_effect = RuntimeError("shared down")
    with pytest.raises(ValueError, match="некорректный набор векторов"):
        mod.reindex(client, store, rev_id, lambda _texts: [])
    registry.finish_index.assert_called_with(new_gen, success=False)
    shared.delete.assert_called_once_with(where={"generation_id": new_gen})
    client.delete_collection.assert_called_once_with(name=mod.collection_name(new_gen))


def test_reindex_skips_when_result_already_published() -> None:
    """Пропускает повторную индексацию, если запрошенный result_id уже покрыт опубликованным поколением."""
    from types import SimpleNamespace
    from uuid import uuid4

    from src.admin.servers.rag.workers.vectors import reindex as mod

    rev_id = str(uuid4())
    old_gen = str(uuid4())
    req_res = str(uuid4())
    newer_res = str(uuid4())

    cursor = MagicMock()
    cursor.__enter__.return_value = cursor
    cursor.fetchone.return_value = (newer_res, 5, 3)

    db = MagicMock()
    db.__enter__.return_value = db
    db.cursor.return_value = cursor

    registry = MagicMock()
    registry.db = db
    registry.original.return_value = SimpleNamespace(document_id=str(uuid4()), revision_id=rev_id)
    registry.published.return_value = old_gen

    store = MagicMock()
    store.registry = registry
    client = MagicMock()
    embed = MagicMock()

    returned = mod.reindex(client, store, rev_id, embed, result_id=req_res)
    assert returned == old_gen
    registry.start_index.assert_not_called()
    embed.assert_not_called()


def _setup_next_task(
    monkeypatch: pytest.MonkeyPatch,
    *,
    job,
    pub_row: tuple | None = None,
):
    """Готовит моки БД, слотов и индексатора для проверки _next_task."""
    from contextlib import nullcontext

    from src.admin.servers.rag.workers.shared import document_slots, worker_store
    from src.admin.servers.rag.workers.vectors import reindex as reindex_mod, worker

    cursor = MagicMock()
    cursor.__enter__.return_value = cursor
    cursor.fetchone.return_value = pub_row

    session = MagicMock()
    db = MagicMock()
    db.__enter__.return_value = db
    db.cursor.return_value = cursor
    conns = iter([session, db])

    monkeypatch.setattr(worker_store, "connect", lambda: next(conns))
    store = MagicMock()
    monkeypatch.setattr(worker_store, "open_store", lambda _db, _minio: store)
    monkeypatch.setattr(document_slots, "claim", MagicMock(return_value=job))
    finish_mock = MagicMock()
    monkeypatch.setattr(document_slots, "finish", finish_mock)
    monkeypatch.setattr(document_slots, "supervise", lambda _s, _j, _cb: nullcontext())
    reindex_mock = MagicMock()
    monkeypatch.setattr(reindex_mod, "reindex", reindex_mock)
    chroma = MagicMock()
    monkeypatch.setattr(worker, "get_chroma_client", lambda: chroma)
    return worker, session, store, chroma, reindex_mock, finish_mock


def test_next_task_sleeps_when_no_job(monkeypatch: pytest.MonkeyPatch) -> None:
    """При пустой очереди ждёт секунду и не вызывает публикацию."""
    worker, _session, _store, _chroma, reindex_mock, finish_mock = _setup_next_task(monkeypatch, job=None)
    sleep_mock = MagicMock()
    monkeypatch.setattr(worker.time, "sleep", sleep_mock)

    worker._next_task(MagicMock())
    sleep_mock.assert_called_once_with(1)
    reindex_mock.assert_not_called()
    finish_mock.assert_not_called()


def test_next_task_skips_already_published_result(monkeypatch: pytest.MonkeyPatch) -> None:
    """Пропускает повторную векторизацию, если результат уже опубликован, и завершает слот."""
    from types import SimpleNamespace
    from uuid import uuid4

    job = SimpleNamespace(revision=str(uuid4()), result=str(uuid4()))
    worker, session, _store, _chroma, reindex_mock, finish_mock = _setup_next_task(
        monkeypatch,
        job=job,
        pub_row=(job.result, 2, 2),
    )

    worker._next_task(MagicMock())
    reindex_mock.assert_not_called()
    finish_mock.assert_called_once_with(session, job, "completed")


def test_next_task_completes_after_successful_reindex(monkeypatch: pytest.MonkeyPatch) -> None:
    """Запускает reindex для неопубликованного результата и отмечает задачу завершённой."""
    from types import SimpleNamespace
    from uuid import uuid4

    job = SimpleNamespace(revision=str(uuid4()), result=str(uuid4()))
    worker, session, store, chroma, reindex_mock, finish_mock = _setup_next_task(
        monkeypatch,
        job=job,
        pub_row=None,
    )

    worker._next_task(MagicMock())
    reindex_mock.assert_called_once_with(
        chroma, store, job.revision, worker.get_embeddings_google, result_id=job.result, force_reindex=False
    )
    finish_mock.assert_called_once_with(session, job, "completed")


def test_reindex_force_reindex_creates_new_generation_for_published_result(monkeypatch: pytest.MonkeyPatch) -> None:
    """При force_reindex=True строит новое поколение даже для уже опубликованного result_id."""
    from types import SimpleNamespace
    from uuid import uuid4

    from src.admin.document_processing import Block
    from src.admin.servers.rag.workers.vectors import reindex as mod

    rev_id = str(uuid4())
    doc_id = str(uuid4())
    old_gen = str(uuid4())
    new_gen = str(uuid4())
    res_id = str(uuid4())

    cursor = MagicMock()
    cursor.__enter__.return_value = cursor
    cursor.fetchone.side_effect = [(res_id, 2, 2), (False,)]
    cursor.__iter__.return_value = iter([])

    db = MagicMock()
    db.__enter__.return_value = db
    db.cursor.return_value = cursor

    registry = MagicMock()
    registry.db = db
    registry.original.return_value = SimpleNamespace(document_id=doc_id, revision_id=rev_id)
    registry.published.return_value = old_gen
    registry.start_index.return_value = (new_gen, res_id)

    store = MagicMock()
    store.registry = registry
    store.read.side_effect = lambda _r, _res, spool: spool(
        Block(block_id="b1", reading_order=0, page_number=1, raw_text="текст", corrected_text="текст")
    )

    shared = MagicMock()
    shared.get.side_effect = lambda ids, include: {"ids": ids, "metadatas": [{"generation_id": new_gen, "position": 0}]}
    collection = MagicMock()
    collection.count.return_value = 1
    collection.get.side_effect = lambda ids, include: {
        "ids": ids,
        "metadatas": [
            {
                "document_id": doc_id,
                "revision_id": rev_id,
                "result_id": res_id,
                "generation_id": new_gen,
                "section_id": mod.sha256(b"b1").hexdigest(),
                "chunk_id": ids[0],
                "page_start": 1,
                "page_end": 1,
            }
        ],
    }

    client = MagicMock()
    client.get_or_create_collection.return_value = shared
    client.create_collection.return_value = collection

    chunk = SimpleNamespace(
        block=Block(block_id="b1", reading_order=0, page_number=1, raw_text="текст", corrected_text="текст"),
        search="текст",
        path="",
    )
    monkeypatch.setattr(mod, "stage_stream", lambda _reg, _gen, _blocks: [chunk])

    # Без force_reindex уже опубликованный result_id пропускается.
    skipped = mod.reindex(client, store, rev_id, lambda texts: [[0.1, 0.2] for _ in texts], result_id=res_id)
    assert skipped == old_gen
    registry.start_index.assert_not_called()

    # С force_reindex=True создаётся и публикуется новое поколение.
    rebuilt = mod.reindex(
        client,
        store,
        rev_id,
        lambda texts: [[0.1, 0.2] for _ in texts],
        result_id=res_id,
        force_reindex=True,
    )
    assert rebuilt == new_gen
    registry.start_index.assert_called_once_with(rev_id)
    registry.finish_index.assert_called_once_with(new_gen, success=True)


def test_next_task_runs_reindex_when_force_reindex_true(monkeypatch: pytest.MonkeyPatch) -> None:
    """При force_reindex=True не пропускает reindex даже для уже опубликованного результата."""
    from types import SimpleNamespace
    from uuid import uuid4

    job = SimpleNamespace(revision=str(uuid4()), result=str(uuid4()), force_reindex=True)
    worker, session, store, chroma, reindex_mock, finish_mock = _setup_next_task(
        monkeypatch,
        job=job,
        pub_row=(job.result, 2, 2),
    )

    worker._next_task(MagicMock())
    reindex_mock.assert_called_once_with(
        chroma, store, job.revision, worker.get_embeddings_google, result_id=job.result, force_reindex=True
    )
    finish_mock.assert_called_once_with(session, job, "completed")


def test_next_task_marks_retry_on_reindex_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """При исключении в reindex переводит задачу в retry."""
    from types import SimpleNamespace
    from uuid import uuid4

    job = SimpleNamespace(revision=str(uuid4()), result=str(uuid4()))
    worker, session, _store, _chroma, reindex_mock, finish_mock = _setup_next_task(
        monkeypatch,
        job=job,
        pub_row=None,
    )
    reindex_mock.side_effect = RuntimeError("chroma unavailable")

    worker._next_task(MagicMock())
    finish_mock.assert_called_once_with(session, job, "retry")
