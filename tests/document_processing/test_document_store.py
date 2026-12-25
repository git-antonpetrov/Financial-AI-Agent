"""Проверяет отказоустойчивость границы хранения до вызова обработчика."""

from hashlib import sha256
from io import BytesIO
from unittest.mock import Mock
from uuid import uuid4

import pytest
from minio import Minio

from src.admin.servers.shared.documents.store import DocumentStore, _verify_report
from src.admin.servers.shared.documents.registry import Artifact, Registry
from src.admin.document_processing import Block, Document, Page, Result, Stage


def test_store_rejects_insecure_client() -> None:
    """Не разрешает обращаться к серверу по HTTP или с коротким ключом SSE-C."""
    with pytest.raises(ValueError, match="HTTPS"):
        DocumentStore(Mock(spec=Registry), Minio("localhost", secure=False), "example")
    with pytest.raises(ValueError):
        DocumentStore(Mock(spec=Registry), Minio("localhost"), "example", b"short")


def test_wrong_digest_prevents_registration() -> None:
    """Не записывает непроверенные байты в бакет или реестр."""
    registry = Mock(spec=Registry)
    client = Minio("localhost")
    client.put_object = Mock()
    store = DocumentStore(registry, client, "example")
    doc = Document(
        document_id=str(uuid4()), filename="file.txt", actual_format="txt", original_sha256=sha256(b"one").hexdigest()
    )
    with pytest.raises(ValueError, match="Хеш"):
        store.register(doc, str(uuid4()), BytesIO(b"two"))
    registry.create_revision.assert_not_called()
    client.put_object.assert_not_called()


@pytest.mark.parametrize("bad_content", [b"", b"two", b"longer"])
def test_invalid_object_never_reaches_processor(bad_content: bytes) -> None:
    """Сверяет размер, хеш и закрытие ответа при отказе до повторной обработки."""
    registry = Mock(spec=Registry)
    registry.original.return_value.original = Artifact("original", "test", sha256(b"one").hexdigest(), 3)
    response = Mock()
    response.read.side_effect = [bad_content, b""]
    client = Minio("localhost")
    client.get_object = Mock(return_value=response)
    process = Mock()
    store = DocumentStore(registry, client, "example")
    with pytest.raises(ValueError, match="размер|Размер"):
        store.reprocess(str(uuid4()), process)
    process.assert_not_called()
    registry.save_result.assert_not_called()
    response.close.assert_called_once()
    response.release_conn.assert_called_once()


def test_rejects_result_of_another_revision() -> None:
    """Запрещает чтение чужого результата при отсутствии пары в реестре."""
    registry = Mock(spec=Registry)
    registry.artifacts.return_value = []
    store = DocumentStore(registry, Minio("localhost"), "example")
    consume = Mock()
    with pytest.raises(ValueError, match="отсутствует"):
        store.read(str(uuid4()), str(uuid4()), consume)
    consume.assert_not_called()


def test_verify_report_accepts_blank_raster_with_skipped_cascade() -> None:
    """Не отклоняет пустой растровый файл со стадиями каскада skipped."""
    doc = Document(
        document_id=str(uuid4()),
        filename="empty.png",
        actual_format="png",
        original_sha256=sha256(b"png").hexdigest(),
        pages=(Page(number=1, width=100, height=100, content_type="blank", method="none", coverage=0),),
    )
    report = Result(
        stages=(
            Stage(name="extraction", status="completed"),
            Stage(name="paddle", status="skipped"),
            Stage(name="deepseek", status="skipped"),
            Stage(name="qwen", status="skipped"),
        )
    )
    assert _verify_report(doc, report) is None


def test_save_handles_block_page_number_beyond_pages_list(monkeypatch: pytest.MonkeyPatch) -> None:
    """Не падает с IndexError, если номер страницы блока превышает длину document.pages."""
    from src.admin.servers.shared.documents import store as store_module

    original_bytes = b"plain text"
    doc_id = str(uuid4())
    rev_id = str(uuid4())
    doc = Document(
        document_id=doc_id,
        filename="note.txt",
        actual_format="txt",
        original_sha256=sha256(original_bytes).hexdigest(),
        pages=(),
    )
    report = Result(stages=(Stage(name="extraction", status="completed"),))
    block = Block(block_id="b1", reading_order=0, page_number=3, raw_text="text", corrected_text="text")

    def fake_read_artifact(_snapshot, _source, collect):
        collect(block)
        return doc, report, None

    monkeypatch.setattr(store_module, "read_artifact", fake_read_artifact)
    objects: dict[str, bytes] = {f"v2/{doc_id}/original/{doc.original_sha256}": original_bytes}

    def get_object(_bucket, key, **_kwargs):
        from minio.error import S3Error

        if key not in objects:
            raise S3Error(None, "NoSuchKey", "absent", key, "id", "host")
        resp = Mock()
        resp.read.side_effect = BytesIO(objects[key]).read
        return resp

    def put_object(_bucket, key, data, size, **_kwargs):
        objects[key] = data.read(size)

    registry = Mock(spec=Registry)
    registry.original.return_value = Mock(
        document_id=doc_id,
        revision_id=rev_id,
        filename="note.txt",
        actual_format="txt",
        sha256=doc.original_sha256,
        original=Artifact("original", f"v2/{doc_id}/original/{doc.original_sha256}", doc.original_sha256, len(original_bytes)),
    )
    client = Minio("localhost")
    client.get_object = Mock(side_effect=get_object)
    client.put_object = Mock(side_effect=put_object)
    store = DocumentStore(registry, client, "example")
    saved_id = store.save(rev_id, BytesIO(b"artifact"))
    assert saved_id
    registry.save_result.assert_called_once()


def test_register_seekable_avoids_temp_file_copy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Не создаёт лишнюю копию в TemporaryFile для seekable-потока и сохраняет fallback."""
    from minio.error import S3Error
    from src.admin.servers.shared.documents import store as store_module

    payload = b"seekable-original-payload"
    doc_id = str(uuid4())
    rev_id = str(uuid4())
    doc = Document(
        document_id=doc_id,
        filename="large.bin",
        actual_format="txt",
        original_sha256=sha256(payload).hexdigest(),
    )
    objects: dict[str, bytes] = {}

    def get_object(_bucket, key, **_kwargs):
        if key not in objects:
            raise S3Error(None, "NoSuchKey", "absent", key, "id", "host")
        resp = Mock()
        resp.read.side_effect = BytesIO(objects[key]).read
        return resp

    def put_object(_bucket, key, data, size, **_kwargs):
        objects[key] = data.read(size)

    registry = Mock(spec=Registry)
    registry.create_revision.side_effect = lambda *args, **kwargs: kwargs["ensure_original"]()
    client = Minio("localhost")
    client.get_object = Mock(side_effect=get_object)
    client.put_object = Mock(side_effect=put_object)
    store = DocumentStore(registry, client, "example")

    real_temp = store_module.TemporaryFile
    temp_calls = 0

    def counting_temp(*args, **kwargs):
        nonlocal temp_calls
        temp_calls += 1
        return real_temp(*args, **kwargs)

    monkeypatch.setattr(store_module, "TemporaryFile", counting_temp)
    store.register(doc, rev_id, BytesIO(payload))
    # Оба вызова TemporaryFile принадлежат _open() внутри _put(), без копирования в register().
    assert temp_calls == 2
    assert objects[f"v2/{doc_id}/original/{doc.original_sha256}"] == payload

    class _NonSeekable:
        """Имитирует непозиционируемый бинарный поток."""

        def __init__(self, raw: bytes) -> None:
            self._buf = BytesIO(raw)

        def read(self, size: int = -1) -> bytes:
            return self._buf.read(size)

        def seekable(self) -> bool:
            return False

    objects.clear()
    temp_calls = 0
    store.register(doc, rev_id, _NonSeekable(payload))
    # Для непозиционируемого потока register() создаёт дополнительный TemporaryFile.
    assert temp_calls == 3
    assert objects[f"v2/{doc_id}/original/{doc.original_sha256}"] == payload


def test_open_store_defaults_to_sse_s3(monkeypatch: pytest.MonkeyPatch) -> None:
    """Без MINIO_SSE_TYPE использует SSE-S3 по умолчанию, совпадая с app-server."""
    from src.admin.servers.rag.workers.shared.worker_store import open_store

    monkeypatch.setenv("DATA_ENCRYPTION_KEY", "ab" * 32)
    monkeypatch.delenv("MINIO_SSE_TYPE", raising=False)
    store = open_store(Mock(), Minio("localhost"))
    assert store.ssec is None
