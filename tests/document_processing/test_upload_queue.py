"""Проверяет возобновление и выдачу загрузок в одноразовом PostgreSQL с имитацией MinIO."""

from base64 import b64encode
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from copy import copy
from hashlib import sha256
from io import BytesIO
import os
import time
from threading import Barrier, Event
from unittest.mock import Mock
from uuid import uuid4

from minio import Minio
from minio.error import S3Error
import psycopg2
from psycopg2 import sql
from psycopg2.errors import DeadlockDetected
import pytest

from src.admin.servers.app.services.document_admin import cancel_revision, restart
from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.servers.shared.documents.registry import Registry
from src.admin.servers.shared.documents.uploads import (
    UploadActor,
    UploadConflict,
    UploadForbidden,
    UploadNotFound,
    UploadQueue,
    UploadUnauthorized,
    materialize,
)
from src.admin.servers.rag.workers.shared.document_slots import Job, candidate, claim, finish
from src.admin.document_processing import Block, Document, Result, Stage, write_artifact
from src.admin.document_processing.contracts.upload import CHUNK_SIZE, PIPELINE_VERSION, Manifest, Request
from tests.document_processing.test_document_registry import registries, registry_sessions  # noqa: F401
from tests.document_processing.test_document_slots import _db


@pytest.fixture
def queue(registries: tuple[Registry, Registry], registry_sessions) -> Iterator[UploadQueue]:  # noqa: F811
    """Выделяет второе соединение той же роли и проверяемые объекты в памяти."""
    admin, vector = registries
    with admin.db, admin.db.cursor() as cur:
        cur.execute("SELECT current_database(), current_user")
        database, role = cur.fetchone()
    with pytest.raises(psycopg2.errors.InsufficientPrivilege), vector.db, vector.db.cursor() as cur:
        cur.execute("SELECT * FROM document_registry.upload_chunks")
    objects: dict[str, bytes] = {}

    def read(bucket, key, **kwargs):
        """Имитирует выдачу байтов по ключу объекта."""
        if key not in objects:
            raise S3Error(None, "NoSuchKey", "absent", key, "id", "host")
        response = Mock()
        response.read.side_effect = BytesIO(objects[key]).read
        return response

    def write(bucket, key, data, size, **kwargs):
        """Сохраняет содержимое объекта до его контрольного чтения."""
        objects[key] = data.read(size)

    client = Minio("localhost")
    client.get_object = Mock(side_effect=read)
    client.put_object = Mock(side_effect=write)
    store = DocumentStore(admin, client, "uploads")
    with closing(psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)) as db:
        with db, db.cursor() as cur:
            cur.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(role)))
        yield UploadQueue(db, registry_sessions[1], store)


def _actor(username: str = "operator") -> UploadActor:
    """Возвращает аутентифицированного пользователя с правами на загрузку документов."""
    return UploadActor(username, is_authenticated=True, can_write_documents=True, can_read_requests=True)


def _manifest(original: bytes, **fields) -> Manifest:
    """Составляет параметры для оригинала и необязательного результата."""
    return Manifest(
        upload_id=str(uuid4()),
        schema_version=2,
        filename="приказ.txt",
        actual_format="txt",
        processing_state="PROCESSED" if fields else "RAW",
        original_sha256=sha256(original).hexdigest(),
        original_size=len(original),
        **fields,
    )


def _chunk(upload: str, data: bytes, *, kind: str = "original", offset: int = 0) -> Request:
    """Кодирует одну часть для штатного приёмника."""
    return Request(operation="chunk", upload_id=upload, kind=kind, offset=offset, data=b64encode(data).decode())


def test_resume_and_lease(queue: UploadQueue) -> None:
    """Различает пропуск, повтор, подмену, смену владельца и повторное получение просроченного задания."""
    data = b"X" * CHUNK_SIZE + b"end"
    manifest = _manifest(data)
    uid = manifest.upload_id
    begin = Request(operation="begin", upload_id=uid, manifest=manifest)
    first = queue.handle("a", begin, actor=_actor())
    assert first.status == "uploading"
    assert queue.handle("a", begin, actor=_actor()) == first
    with pytest.raises(UploadConflict):
        queue.handle(
            "a",
            begin.model_copy(update={"manifest": manifest.model_copy(update={"filename": "other"})}),
            actor=_actor(),
        )
    status = Request(operation="status", upload_id=uid)
    with pytest.raises(UploadNotFound):
        queue.handle("b", status)
    finish = Request(operation="finish", upload_id=uid)
    last = _chunk(uid, b"end", offset=CHUNK_SIZE)
    with pytest.raises(UploadConflict):
        queue.handle("a", last, actor=_actor())
    with pytest.raises(ValueError, match="Размер"):
        queue.handle("a", _chunk(uid, b"X"), actor=_actor())
    head = _chunk(uid, data[:CHUNK_SIZE])
    partial = queue.handle("a", head, actor=_actor())
    assert partial.original_offset == CHUNK_SIZE
    assert partial == queue.handle("a", head, actor=_actor()) == queue.handle("a", status)
    with pytest.raises(UploadConflict):
        queue.handle("a", finish, actor=_actor())
    queue.handle("a", last, actor=_actor())
    with queue.db, queue.db.cursor() as cur:
        cur.execute("SELECT encrypted_data FROM document_registry.upload_chunks WHERE byte_offset=0")
        assert b"X" * 64 not in bytes(cur.fetchone()[0])
    queued = queue.handle("a", finish, actor=_actor())
    assert queued.route == "extraction" and queued.status == "queued"
    assert queued == queue.handle("a", finish, actor=_actor()) == queue.handle("a", last, actor=_actor())
    with pytest.raises(UploadConflict):
        queue.handle("a", _chunk(uid, b"bad", offset=CHUNK_SIZE), actor=_actor())
    with queue.db, queue.db.cursor() as cur:
        cur.execute("SELECT count(encrypted_data) FROM document_registry.upload_chunks")
        assert cur.fetchone() == (0,)
    with queue.store.original(first.revision_id) as original:
        assert original.read() == data
    old = queue.claim()
    assert old is not None and queue.claim() is None
    with queue.db, queue.db.cursor() as cur:
        cur.execute("UPDATE document_registry.uploads SET lease_until=now()-interval '1 second'")
    claim = queue.claim()
    assert claim and claim.token != old.token and claim.receipt.receipt_id == first.receipt_id
    with pytest.raises(UploadConflict):
        queue.complete(old, success=True)
    assert queue.complete(claim, success=True).status == "completed"
    assert queue.handle("a", begin, actor=_actor()).status == "completed"
    assert queue.claim() is None


@pytest.mark.parametrize("version", [PIPELINE_VERSION, "0.9"])
def test_processed(queue: UploadQueue, version: str, registry_sessions) -> None:  # noqa: F811
    """Сверяет комплект и для устаревшей версии, исключая её из индексации."""
    data = b"source"
    document = Document(
        document_id=str(uuid4()), filename="приказ.txt", actual_format="txt", original_sha256=sha256(data).hexdigest()
    )
    result = Result(stages=(Stage(name="extract", status="completed"),))
    block = Block(block_id="b", source_address="/0", reading_order=0, raw_text="текст")
    output = BytesIO()
    write_artifact(output, BytesIO(data), document, [block], result)
    artifact = output.getvalue()
    manifest = _manifest(
        data,
        document_id=document.document_id,
        pipeline_version=version,
        quality_report=result,
        artifact_size=len(artifact),
        artifact_sha256=sha256(artifact).hexdigest(),
    )
    uid = manifest.upload_id
    queue.handle("a", Request(operation="begin", upload_id=uid, manifest=manifest), actor=_actor())
    queue.handle("a", _chunk(uid, artifact, kind="artifact"), actor=_actor())
    queue.handle("a", _chunk(uid, data), actor=_actor())
    finish = Request(operation="finish", upload_id=uid)
    receipt = queue.handle("a", finish, actor=_actor())
    assert queue.handle("a", finish, actor=_actor()) == receipt
    if version == PIPELINE_VERSION:
        assert receipt.route == "metadata" and receipt.result_id
        assert queue.store.registry.artifacts(receipt.revision_id, receipt.result_id) == []
        sessions, key, _, _ = registry_sessions
        worker = DocumentStore(Registry(sessions[3], key), queue.store.client, "uploads")
        task = claim(sessions[3], uid)
        assert task.result == receipt.result_id
        materialize(worker, task.revision, task.result)
        assert len(queue.store.registry.artifacts(receipt.revision_id, receipt.result_id)) == 6
    else:
        assert receipt.route == "extraction" and receipt.reason == "obsolete_pipeline"
        assert receipt.result_id is None
    other = manifest.model_copy(update={"upload_id": str(uuid4())})
    with pytest.raises(UploadConflict):
        queue.handle("b", Request(operation="begin", upload_id=other.upload_id, manifest=other), actor=_actor("b"))


def _processed_artifact(data: bytes, document_id: str, text: str) -> tuple[Result, bytes]:
    """Собирает совместимый JSONL с заданным document_id и текстом блока."""
    document = Document(
        document_id=document_id, filename="приказ.txt", actual_format="txt", original_sha256=sha256(data).hexdigest()
    )
    result = Result(stages=(Stage(name="extract", status="completed"),))
    output = BytesIO()
    write_artifact(
        output,
        BytesIO(data),
        document,
        [Block(block_id="b", source_address="/0", reading_order=0, raw_text=text)],
        result,
    )
    return result, output.getvalue()


def _finish_processed(
    queue: UploadQueue, data: bytes, document_id: str, artifact: bytes, result: Result, owner: str = "a"
):
    """Передаёт комплект PROCESSED и возвращает квитанцию finish."""
    manifest = _manifest(
        data,
        document_id=document_id,
        pipeline_version=PIPELINE_VERSION,
        quality_report=result,
        artifact_size=len(artifact),
        artifact_sha256=sha256(artifact).hexdigest(),
    )
    uid = manifest.upload_id
    queue.handle(owner, Request(operation="begin", upload_id=uid, manifest=manifest), actor=_actor(owner))
    queue.handle(owner, _chunk(uid, artifact, kind="artifact"), actor=_actor(owner))
    queue.handle(owner, _chunk(uid, data), actor=_actor(owner))
    return queue.handle(owner, Request(operation="finish", upload_id=uid), actor=_actor(owner))


def _materialize_pending(queue: UploadQueue, sessions_bundle, receipt) -> None:
    """Сохраняет клиентский результат через штатный materialize под занятым местом."""
    sessions, key, _, _ = sessions_bundle
    worker = DocumentStore(Registry(sessions[3], key), queue.store.client, "uploads")
    task = claim(sessions[3], receipt.upload_id)
    assert task is not None and task.result == receipt.result_id
    materialize(worker, task.revision, task.result)


def test_rebind_processed_after_cancelled_raw(queue: UploadQueue, registry_sessions) -> None:  # noqa: F811
    """После отмены RAW принимает повторный PROCESSED тех же байт с другим document_id."""
    data = b"source"
    raw = _manifest(data)
    first = queue.handle("a", Request(operation="begin", upload_id=raw.upload_id, manifest=raw), actor=_actor())
    queue.handle("a", _chunk(raw.upload_id, data), actor=_actor())
    queued = queue.handle("a", Request(operation="finish", upload_id=raw.upload_id), actor=_actor())
    assert queued.status == "queued" and queued.route == "extraction" and queued.result_id is None
    with queue.db, queue.db.cursor() as cur:
        cur.execute(
            """UPDATE document_registry.uploads
               SET status='cancelled', pending_result=NULL, slot=NULL, lease_token=NULL, lease_until=NULL
               WHERE upload_id=%s""",
            (raw.upload_id,),
        )
        cur.execute(
            "UPDATE document_registry.upload_chunks SET encrypted_data=NULL WHERE upload_id=%s",
            (raw.upload_id,),
        )
    rebound_id = str(uuid4())
    result, artifact = _processed_artifact(data, rebound_id, "готовый текст")
    receipt = _finish_processed(queue, data, rebound_id, artifact, result)
    assert receipt.revision_id == first.revision_id
    assert receipt.document_id == first.document_id != rebound_id
    assert receipt.route == "metadata" and receipt.result_id and receipt.reason is None
    with queue.db, queue.db.cursor() as cur:
        cur.execute(
            "SELECT pending_result, status FROM document_registry.uploads WHERE upload_id=%s",
            (receipt.upload_id,),
        )
        pending, status = cur.fetchone()
        assert status == "queued" and str(pending) == receipt.result_id
        cur.execute(
            """SELECT count(*) FROM document_registry.upload_chunks
               WHERE upload_id=%s AND kind='artifact' AND encrypted_data IS NOT NULL""",
            (receipt.upload_id,),
        )
        assert cur.fetchone()[0] > 0
    _materialize_pending(queue, registry_sessions, receipt)
    texts: list[str] = []
    headers: list[str] = []
    queue.store.read(
        receipt.revision_id,
        receipt.result_id,
        lambda block: texts.append(block.raw_text),
        on_header=lambda header: headers.append(header.document_id),
    )
    assert texts == ["готовый текст"]
    assert headers == [first.document_id]
    with queue.db, queue.db.cursor() as cur:
        cur.execute(
            "SELECT pending_result, result_id FROM document_registry.uploads WHERE upload_id=%s",
            (receipt.upload_id,),
        )
        pending, saved = cur.fetchone()
        assert pending is None and str(saved) == receipt.result_id
        cur.execute(
            """SELECT count(*) FROM document_registry.processing_results
               WHERE revision_id=%s AND successful""",
            (receipt.revision_id,),
        )
        assert cur.fetchone()[0] == 1


def test_processed_repeat_keeps_successful_text(queue: UploadQueue, registry_sessions) -> None:  # noqa: F811
    """Не затирает уже сохранённый успешный текст повторной загрузкой тех же байт."""
    data = b"source"
    first_id = str(uuid4())
    first_result, first_artifact = _processed_artifact(data, first_id, "первый текст")
    first = _finish_processed(queue, data, first_id, first_artifact, first_result)
    assert first.route == "metadata" and first.result_id
    _materialize_pending(queue, registry_sessions, first)
    sessions, key, _, _ = registry_sessions
    vector_registry = Registry(sessions[1], key)
    generation, _ = vector_registry.start_index(first.revision_id)
    vector_registry.finish_index(generation, True)
    second_id = str(uuid4())
    second_result, second_artifact = _processed_artifact(data, second_id, "второй текст")
    second = _finish_processed(queue, data, second_id, second_artifact, second_result, owner="b")
    assert second.revision_id == first.revision_id
    assert second.document_id == first.document_id
    assert second.status == "completed" and second.result_id == first.result_id
    texts: list[str] = []
    queue.store.read(first.revision_id, first.result_id, lambda block: texts.append(block.raw_text))
    assert texts == ["первый текст"]
    with queue.db, queue.db.cursor() as cur:
        cur.execute(
            """SELECT count(*) FROM document_registry.processing_results
               WHERE revision_id=%s AND successful""",
            (first.revision_id,),
        )
        assert cur.fetchone()[0] == 1


def test_dedup_with_result_without_publication_queues_indexing(queue: UploadQueue, registry_sessions) -> None:  # noqa: F811
    """При сохранённом результате без публикации не завершает дубль, а ставит его в очередь."""
    data = b"unpublished-result-bytes"
    first_id = str(uuid4())
    first_result, first_artifact = _processed_artifact(data, first_id, "текст без публикации")
    first = _finish_processed(queue, data, first_id, first_artifact, first_result)
    _materialize_pending(queue, registry_sessions, first)

    # Пока первая загрузка ещё running и не опубликована, дубль отражает running, а не completed.
    active_dup_id = str(uuid4())
    active_res, active_art = _processed_artifact(data, active_dup_id, "другой текст")
    active_dup = _finish_processed(queue, data, active_dup_id, active_art, active_res, owner="b")
    assert active_dup.revision_id == first.revision_id
    assert active_dup.status == "running"

    # После падения первой загрузки без публикации дубль встаёт в queued с уже сохранённым result_id.
    with queue.db, queue.db.cursor() as cur:
        cur.execute(
            "UPDATE document_registry.uploads SET status='failed', slot=NULL, lease_token=NULL, lease_until=NULL WHERE upload_id=%s",
            (first.upload_id,),
        )
    queued_dup_id = str(uuid4())
    queued_res, queued_art = _processed_artifact(data, queued_dup_id, "третий текст")
    queued_dup = _finish_processed(queue, data, queued_dup_id, queued_art, queued_res, owner="c")
    assert queued_dup.revision_id == first.revision_id
    assert queued_dup.status == "queued"
    assert queued_dup.result_id == first.result_id


def test_integrity_error(queue: UploadQueue) -> None:
    """Не регистрирует повреждённый оригинал и не ставит его в очередь."""
    manifest = _manifest(b"expected")
    uid = manifest.upload_id
    first = queue.handle("a", Request(operation="begin", upload_id=uid, manifest=manifest), actor=_actor())
    queue.handle("a", _chunk(uid, b"replaced"), actor=_actor())
    with pytest.raises(ValueError, match="SHA-256"):
        queue.handle("a", Request(operation="finish", upload_id=uid), actor=_actor())
    with pytest.raises(ValueError):
        queue.store.registry.original(first.revision_id)
    assert queue.claim() is None


def test_existing_document(queue: UploadQueue) -> None:
    """Не присоединяет к чужому документу новую редакцию, даже если он создан вне API."""
    data = b"source"
    manifest = _manifest(data).model_copy(update={"document_id": str(uuid4())})
    doc = Document(
        document_id=manifest.document_id,
        filename=manifest.filename,
        actual_format="txt",
        original_sha256=manifest.original_sha256,
    )
    queue.store.register(doc, str(uuid4()), BytesIO(data))
    uid = manifest.upload_id
    queue.handle("a", Request(operation="begin", upload_id=uid, manifest=manifest), actor=_actor())
    queue.handle("a", _chunk(uid, data), actor=_actor())
    with pytest.raises(UploadConflict):
        queue.handle("a", Request(operation="finish", upload_id=uid), actor=_actor())
    assert queue.claim() is None


def test_bad_processed(queue: UploadQueue) -> None:
    """При несоответствии отчёта отклоняет результат до записи оригинала."""
    data = b"source"
    doc = Document(
        document_id=str(uuid4()), filename="приказ.txt", actual_format="txt", original_sha256=sha256(data).hexdigest()
    )
    output = BytesIO()
    write_artifact(
        output,
        BytesIO(data),
        doc,
        [Block(block_id="b", source_address="/0", reading_order=0, raw_text="текст")],
        Result(stages=(Stage(name="extract", status="completed"),)),
    )
    artifact = output.getvalue()
    manifest = _manifest(
        data,
        document_id=doc.document_id,
        pipeline_version=PIPELINE_VERSION,
        quality_report=Result(stages=(Stage(name="different", status="completed"),)),
        artifact_size=len(artifact),
        artifact_sha256=sha256(artifact).hexdigest(),
    )
    uid = manifest.upload_id
    receipt = queue.handle("a", Request(operation="begin", upload_id=uid, manifest=manifest), actor=_actor())
    queue.handle("a", _chunk(uid, data), actor=_actor())
    queue.handle("a", _chunk(uid, artifact, kind="artifact"), actor=_actor())
    with pytest.raises(ValueError, match="Манифест"):
        queue.handle("a", Request(operation="finish", upload_id=uid), actor=_actor())
    queue.store.client.put_object.assert_not_called()
    with pytest.raises(ValueError):
        queue.store.registry.original(receipt.revision_id)
    assert queue.claim() is None


def test_concurrent_finish(queue: UploadQueue) -> None:
    """Проверяет одновременные повторы через независимые транзакции PostgreSQL."""
    manifest = _manifest(b"source")
    uid = manifest.upload_id
    with queue.db, queue.db.cursor() as cur:
        cur.execute("SELECT current_database(), current_user")
        database, role = cur.fetchone()
    with closing(psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)) as db:
        with db, db.cursor() as cur:
            cur.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(role)))
        other = copy(queue)
        other.db = db
        barrier = Barrier(2, timeout=10)

        def transfer(worker):
            """Синхронизирует два запроса к одной загрузке перед каждой операцией."""
            receipts = []
            for request in (
                Request(operation="begin", upload_id=uid, manifest=manifest),
                _chunk(uid, b"source"),
                Request(operation="finish", upload_id=uid),
            ):
                barrier.wait()
                receipts.append(worker.handle("a", request, actor=_actor()))
            return receipts

        with ThreadPoolExecutor(max_workers=2) as executor:
            left, right = executor.map(transfer, (queue, other))
        assert left == right
        assert queue.claim() is not None and other.claim() is None
        queue.store.client.put_object.assert_called_once()


def _lock_waiter_present(monitor) -> bool:
    """Проверяет, что в тестовой БД есть сеанс, ожидающий блокировку PostgreSQL."""
    with monitor.cursor() as cur:
        cur.execute(
            """SELECT EXISTS (
                   SELECT 1 FROM pg_stat_activity
                   WHERE datname = current_database()
                     AND pid <> pg_backend_pid()
                     AND wait_event_type = 'Lock'
               )"""
        )
        return bool(cur.fetchone()[0])


def test_finish_and_restart_during_first_registration(queue: UploadQueue) -> None:
    """Не даёт restart зависнуть, пока первый finish держит загрузку до регистрации редакции."""
    data = b"first-finish"
    manifest = _manifest(data)
    uid = manifest.upload_id
    receipt = queue.handle("a", Request(operation="begin", upload_id=uid, manifest=manifest), actor=_actor())
    queue.handle("a", _chunk(uid, data), actor=_actor())
    with queue.db, queue.db.cursor() as cur:
        cur.execute("SELECT current_database(), current_user")
        database, role = cur.fetchone()

    entered = Event()
    release = Event()
    original_register = queue.store.register

    def paused_register(*args, **kwargs):
        """Оставляет finish на строке загрузки до параллельного restart."""
        entered.set()
        if not release.wait(timeout=5):
            raise TimeoutError("Регистрация не дождалась параллельного restart")
        return original_register(*args, **kwargs)

    queue.store.register = paused_register
    finish_request = Request(operation="finish", upload_id=uid)
    finished = None
    try:
        with closing(psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)) as restart_db, closing(
            psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)
        ) as monitor:
            with restart_db, restart_db.cursor() as cur:
                cur.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(role)))
            monitor.autocommit = True
            pool = ThreadPoolExecutor(max_workers=2)
            try:
                finish_future = pool.submit(queue.handle, "a", finish_request, actor=_actor())
                assert entered.wait(timeout=5)
                restart_future = pool.submit(restart, restart_db, receipt.revision_id, False)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if restart_future.done() or _lock_waiter_present(monitor):
                        break
                    time.sleep(0.01)
                else:
                    pytest.fail("restart не начал ожидание и не завершился до регистрации")
                release.set()
                finished = finish_future.result(timeout=5)
                with pytest.raises(ValueError):
                    restart_future.result(timeout=5)
            except BaseException:
                release.set()
                with monitor.cursor() as cur:
                    cur.execute(
                        """SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                           WHERE datname = current_database() AND pid <> pg_backend_pid()"""
                    )
                raise
            finally:
                pool.shutdown(wait=True, cancel_futures=True)
    finally:
        release.set()
        queue.store.register = original_register

    assert finished is not None and finished.status == "queued"
    assert queue.store.registry.original(receipt.revision_id).sha256 == manifest.original_sha256
    with queue.db, queue.db.cursor() as cur:
        cur.execute(
            "SELECT status FROM document_registry.uploads WHERE upload_id=%s",
            (uid,),
        )
        assert cur.fetchone()[0] == "queued"


def _finish_raw_upload(queue: UploadQueue, data: bytes):
    """Передаёт RAW-оригинал через штатные begin, chunk и finish."""
    manifest = _manifest(data)
    uid = manifest.upload_id
    queue.handle("a", Request(operation="begin", upload_id=uid, manifest=manifest), actor=_actor())
    queue.handle("a", _chunk(uid, data), actor=_actor())
    return queue.handle("a", Request(operation="finish", upload_id=uid), actor=_actor())


def _admin_connection(database: str, role: str):
    """Открывает соединение тестовой БД под ролью административного API."""
    db = psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)
    with db, db.cursor() as cur:
        cur.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(role)))
    return db


def test_restart_wait_and_cancel_share_upload_lock_order(queue: UploadQueue) -> None:
    """Не даёт restart и cancel взаимно заблокировать несколько загрузок одной редакции."""
    data = b"lock-order-bytes"
    first = _finish_raw_upload(queue, data)
    revision = first.revision_id
    for _ in range(31):
        duplicate = _finish_raw_upload(queue, data)
        assert duplicate.revision_id == revision
    with queue.db, queue.db.cursor() as cur:
        cur.execute("SELECT current_database(), current_user")
        database, role = cur.fetchone()
        cur.execute(
            "SELECT count(*) FROM document_registry.uploads WHERE revision_id=%s",
            (revision,),
        )
        assert cur.fetchone()[0] == 32

    def invoke(db, operation):
        """Вызывает штатную операцию и пропускает ожидаемые прикладные отказы."""
        try:
            return operation(db)
        except (LookupError, ValueError):
            return None

    with closing(_admin_connection(database, role)) as restart_db, closing(
        _admin_connection(database, role)
    ) as cancel_db, closing(_admin_connection(database, role)) as holder, closing(
        psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)
    ) as monitor:
        monitor.autocommit = True
        pool = ThreadPoolExecutor(max_workers=2)
        try:
            for _ in range(120):
                with queue.db, queue.db.cursor() as cur:
                    cur.execute(
                        """UPDATE document_registry.uploads
                           SET status='queued', slot=NULL, lease_token=NULL, lease_until=NULL
                           WHERE upload_id=%s""",
                        (first.upload_id,),
                    )
                holder_cur = holder.cursor()
                try:
                    holder_cur.execute(
                        """SELECT upload_id FROM document_registry.uploads
                           WHERE revision_id=%s
                           ORDER BY queued_at DESC NULLS LAST, upload_id DESC
                           LIMIT 1""",
                        (revision,),
                    )
                    held_id = holder_cur.fetchone()[0]
                    holder_cur.execute(
                        "SELECT 1 FROM document_registry.uploads WHERE upload_id=%s FOR UPDATE",
                        (held_id,),
                    )
                    barrier = Barrier(2, timeout=10)

                    def run_restart():
                        """Синхронизирует restart с отменой той же редакции."""
                        barrier.wait()
                        return invoke(restart_db, lambda db: restart(db, revision, False))

                    def run_cancel():
                        """Синхронизирует cancel_revision с повтором той же редакции."""
                        barrier.wait()
                        return invoke(cancel_db, lambda db: cancel_revision(db, revision))

                    restart_future = pool.submit(run_restart)
                    cancel_future = pool.submit(run_cancel)
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        if (restart_future.done() and cancel_future.done()) or _lock_waiter_present(monitor):
                            break
                        time.sleep(0.01)
                    else:
                        pytest.fail("restart и cancel не начали ожидание блокировки загрузок")
                    holder.commit()
                    try:
                        restart_future.result(timeout=10)
                        cancel_future.result(timeout=10)
                    except DeadlockDetected as exc:
                        pytest.fail(f"Конкурентные restart и cancel получили DeadlockDetected: {exc}")
                except BaseException:
                    holder.rollback()
                    with monitor.cursor() as cur:
                        cur.execute(
                            """SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                               WHERE datname = current_database() AND pid <> pg_backend_pid()"""
                        )
                    raise
                finally:
                    holder_cur.close()
                    if not holder.closed:
                        holder.rollback()
        finally:
            pool.shutdown(wait=True, cancel_futures=True)


@pytest.mark.parametrize("limit", [1, 2])
def test_shared_worker_limit(queue: UploadQueue, registry_sessions, limit: int) -> None:  # noqa: F811
    """Проверяет общий допуск для разных владельцев при конкуренции, отзыве аренды и аварии."""
    _, _, roles, database = registry_sessions
    uploads = []
    for owner in ("alice", "bob", "carol"):
        data = owner.encode()
        manifest = _manifest(data)
        uid = manifest.upload_id
        queue.handle(owner, Request(operation="begin", upload_id=uid, manifest=manifest), actor=_actor(owner))
        queue.handle(owner, _chunk(uid, data), actor=_actor(owner))
        assert queue.handle(owner, Request(operation="finish", upload_id=uid), actor=_actor(owner)).status == "queued"
        uploads.append(uid)

    with ExitStack() as stack:
        workers = {
            uid: stack.enter_context(closing(_db(database, roles["document_app"]))) for uid in uploads
        }
        with queue.db, queue.db.cursor() as cur:
            cur.execute("UPDATE document_registry.worker_settings SET file_limit=%s", (limit,))
        barrier = Barrier(len(uploads), timeout=10)

        def compete(uid: str) -> Job | None:
            """Синхронизирует независимые сеансы перед запросом места."""
            barrier.wait()
            return claim(workers[uid], uid)

        with ThreadPoolExecutor(max_workers=len(uploads)) as pool:
            running = [job for job in pool.map(compete, uploads) if job]
        assert len(running) == limit
        waiting = next(uid for uid in uploads if all(uid != job.upload for job in running))
        spare = workers[waiting]
        with queue.db, queue.db.cursor() as cur:
            cur.execute("UPDATE document_registry.worker_settings SET file_limit=1")
        assert not claim(spare, waiting)
        if limit == 2:
            revoked = running.pop()
            # Имитирует отзыв аренды до остановки процесса, удерживающего сеансовую блокировку.
            with closing(_db(database)) as owner_db, owner_db, owner_db.cursor() as cur:
                cur.execute(
                    """UPDATE document_registry.uploads SET status='failed',slot=NULL,lease_token=NULL,
                       lease_until=NULL WHERE upload_id=%s""",
                    (revoked.upload,),
                )
            with pytest.raises(RuntimeError, match="отменено"):
                finish(workers[revoked.upload], revoked, "completed")
            workers[revoked.upload].close()
            assert not claim(spare, waiting)

        job, = running
        workers[job.upload].close()
        assert not claim(spare, waiting)
        with queue.db, queue.db.cursor() as cur:
            cur.execute("UPDATE document_registry.uploads SET lease_until=now() WHERE upload_id=%s", (job.upload,))
        assert candidate(spare) == job.upload
        recovered = claim(spare, job.upload)
        assert recovered and recovered.token != job.token and recovered.generation == job.generation
        finish(spare, recovered, "completed")
        spare.close()
        with closing(_db(database, roles["document_app"])) as worker:
            assert claim(worker, waiting)


def test_handle_requires_authenticated_actor(queue: UploadQueue) -> None:
    """Требует аутентифицированного пользователя с правом записи для begin, chunk и finish."""
    data = b"protected"
    manifest = _manifest(data)
    uid = manifest.upload_id
    begin = Request(operation="begin", upload_id=uid, manifest=manifest)
    chunk = _chunk(uid, data)
    finish_req = Request(operation="finish", upload_id=uid)
    unauth = UploadActor("cert-cn", is_authenticated=False)
    readonly = UploadActor("viewer", is_authenticated=True, can_write_documents=False)

    for bad_actor in (None, unauth):
        with pytest.raises(UploadUnauthorized):
            queue.handle("a", begin, actor=bad_actor)
    with pytest.raises(UploadForbidden):
        queue.handle("a", begin, actor=readonly)

    queue.handle("a", begin, actor=_actor())
    for bad_actor in (None, unauth):
        with pytest.raises(UploadUnauthorized):
            queue.handle("a", chunk, actor=bad_actor)
    with pytest.raises(UploadForbidden):
        queue.handle("a", chunk, actor=readonly)

    queue.handle("a", chunk, actor=_actor())
    for bad_actor in (None, unauth):
        with pytest.raises(UploadUnauthorized):
            queue.handle("a", finish_req, actor=bad_actor)
    with pytest.raises(UploadForbidden):
        queue.handle("a", finish_req, actor=readonly)
