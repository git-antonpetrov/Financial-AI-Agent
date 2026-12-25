"""Проверяет автоматическую публикацию каскада, исторический confirm-review и отмену редакции cancel."""

from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
from minio import Minio
from minio.error import S3Error
import pymupdf
import pytest

from src.admin.document_processing import Block, Document, Page, Result, Stage, write_artifact
from src.admin.document_processing.contracts import BoundingBox, Correction, Preparation, Reading
from src.admin.document_processing.contracts.upload import PIPELINE_VERSION, Manifest
from src.admin.servers.app.routers import document_registry as registry_router_module
from src.admin.servers.app.security import CurrentUser, Permission
from src.admin.servers.app.security.rbac import Role
from src.admin.servers.app.services import document_admin
from src.admin.servers.rag.workers.documents import processor
from src.admin.servers.shared.documents.pdf_publication import review_previews
from src.admin.servers.shared.documents.registry import Artifact, Revision, _queue_review
from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.servers.shared.documents.uploads import materialize


def _full_report(
    *,
    verify_status: str = "completed",
    warnings: tuple[str, ...] = (),
    verify_warnings: tuple[str, ...] = (),
) -> Result:
    """Формирует отчёт с полным набором этапов обработки текстового документа."""
    return Result(
        stages=(
            Stage(name="extraction", status="completed"),
            Stage(name="paddle", status="completed"),
            Stage(name="deepseek", status="completed"),
            Stage(name="qwen", status=verify_status, warnings=verify_warnings),
        ),
        warnings=warnings,
    )


def _build_artifact(
    original_bytes: bytes,
    document_id: str,
    blocks: list[Block],
    report: Result,
    *,
    filename: str = "act.txt",
    doc_warnings: tuple[str, ...] = (),
    pages: tuple[Page, ...] = (),
) -> tuple[Document, BytesIO]:
    """Записывает канонический артефакт JSONL в буфер памяти."""
    document = Document(
        document_id=document_id,
        filename=filename,
        actual_format="txt",
        original_sha256=sha256(original_bytes).hexdigest(),
        warnings=doc_warnings,
        pages=pages,
    )
    stream = BytesIO()
    write_artifact(stream, BytesIO(original_bytes), document, blocks, report)
    stream.seek(0)
    return document, stream


class _MemoryMinio:
    """Хранит объекты MinIO в памяти для модульной проверки DocumentStore."""

    def __init__(self) -> None:
        """Инициализирует пустое хранилище и HTTPS-клиент с перехваченными методами."""
        self.objects: dict[str, bytes] = {}
        self.client = Minio("localhost")
        self.client.get_object = Mock(side_effect=self._get)
        self.client.put_object = Mock(side_effect=self._put)

    def _get(self, bucket: str, key: str, **kwargs):
        """Отдаёт сохранённый объект или имитирует NoSuchKey."""
        if key not in self.objects:
            raise S3Error(None, "NoSuchKey", "absent", key, "id", "host")
        response = Mock()
        response.read.side_effect = BytesIO(self.objects[key]).read
        return response

    def _put(self, bucket: str, key: str, data, size: int, **kwargs) -> None:
        """Сохраняет байты объекта в словарь."""
        self.objects[key] = data.read(size)


class _MemoryRegistry:
    """Имитирует Registry для проверки save/read/confirm_review без PostgreSQL."""

    def __init__(self, revision: Revision, db=None, cipher=None) -> None:
        """Регистрирует одну редакцию и словарь сохранённых результатов."""
        self._revision = revision
        self.db = db
        self.cipher = cipher
        self.saved_results: dict[str, dict] = {}

    def original(self, revision_id: str) -> Revision:
        """Возвращает зарегистрированный оригинал."""
        assert revision_id == self._revision.revision_id
        return self._revision

    def save_result(
        self,
        revision_id: str,
        result_id: str,
        artifacts: list[Artifact],
        blocks,
        result: Result,
        *,
        successful: bool | None = None,
        review_source: tuple[str, str] | None = None,
    ) -> None:
        """Сохраняет комплект артефактов, блоки и признак успешности результата."""
        if review_source:
            with self.db, self.db.cursor() as cur:
                _queue_review(cur, revision_id, result_id, review_source)
        self.saved_results[result_id] = {
            "revision_id": revision_id,
            "artifacts": list(artifacts),
            "blocks": list(blocks),
            "result": result,
            "successful": successful,
        }

    def artifacts(self, revision_id: str, result_id: str) -> list[Artifact]:
        """Возвращает артефакты сохранённого результата."""
        entry = self.saved_results.get(result_id)
        if not entry or entry["revision_id"] != revision_id:
            return []
        return list(entry["artifacts"])


def _make_memory_store(original_bytes: bytes, *, db=None, cipher=None) -> tuple[DocumentStore, _MemoryRegistry, Revision]:
    """Создаёт DocumentStore поверх памяти с уже зарегистрированным оригиналом."""
    doc_id = str(uuid4())
    rev_id = str(uuid4())
    digest = sha256(original_bytes).hexdigest()
    key = f"v2/{doc_id}/original/{digest}"
    minio = _MemoryMinio()
    minio.objects[key] = original_bytes
    revision = Revision(
        document_id=doc_id,
        revision_id=rev_id,
        sha256=digest,
        filename="act.txt",
        actual_format="txt",
        original=Artifact("original", key, digest, len(original_bytes)),
    )
    registry = _MemoryRegistry(revision, db=db, cipher=cipher)
    store = DocumentStore(registry, minio.client, "document-registry")
    return store, registry, revision


def test_store_separates_hard_errors_from_review_and_saves_unsuccessful() -> None:
    """Публикует итоговый текст автоматически и отклоняет только жёсткие ошибки."""
    original_bytes = "Пример текста для проверки.".encode("utf-8")
    store, registry, revision = _make_memory_store(original_bytes)
    uncertain_block = Block(
        block_id="b1",
        reading_order=0,
        source_address="line:1",
        raw_text="Пример текста для проверки.",
        corrected_text="Пример текста для проверки.",
        quality_flags=("correction_uncertain",),
    )
    report = _full_report(verify_warnings=("correction_uncertain",))
    doc, stream = _build_artifact(original_bytes, revision.document_id, [uncertain_block], report)

    DocumentStore.validate(doc, BytesIO(original_bytes), stream, report)
    stream.seek(0)
    rid = store.save(revision.revision_id, stream)
    assert rid in registry.saved_results
    assert registry.saved_results[rid]["successful"] is not False

    seen: list[Block] = []
    loaded_report = store.read(revision.revision_id, rid, seen.append)
    assert len(seen) == 1
    assert loaded_report == report

    # Жёсткие ошибки должны отклоняться обычным ValueError даже при allow_review=True.
    hard_report = Result(stages=(Stage(name="extraction", status="failed"),))
    hard_doc, hard_stream = _build_artifact(original_bytes, revision.document_id, [uncertain_block], hard_report)
    with pytest.raises(ValueError):
        DocumentStore.validate(hard_doc, BytesIO(original_bytes), hard_stream, hard_report, allow_review=True)

    ocr_failed_report = _full_report(warnings=("ocr_failed",))
    ocr_doc, ocr_stream = _build_artifact(original_bytes, revision.document_id, [uncertain_block], ocr_failed_report)
    with pytest.raises(ValueError):
        DocumentStore.validate(ocr_doc, BytesIO(original_bytes), ocr_stream, ocr_failed_report, allow_review=True)


def test_pdf_review_preview_ignores_opaque_annotation() -> None:
    """Сверяет видимость исходного текста под непрозрачной аннотацией с растром без неё."""
    regions = {"0": (1, 15, 10, 80, 30)}
    with pymupdf.open() as pdf:
        page = pdf.new_page(width=200, height=200)
        page.insert_text((20, 25), "Test 42")
        clean = pdf.tobytes()
        annotation = page.add_rect_annot(pymupdf.Rect(5, 2, 90, 40))
        annotation.set_colors(stroke=(0, 0, 0), fill=(0, 0, 0))
        annotation.update(opacity=1)
        annotated = pdf.tobytes()
    expected = review_previews(BytesIO(clean), regions)
    assert expected["0"]
    assert review_previews(BytesIO(annotated), regions) == expected


def test_pdf_gap_does_not_block_cascade_publication() -> None:
    """Публикует итоговый текст каскада даже при оставшемся флаге пропуска OCR."""
    with pymupdf.open() as pdf:
        pdf.new_page(width=200, height=200).insert_text((20, 25), "Test 42")
        original = pdf.tobytes()
    store, registry, revision = _make_memory_store(original)
    revision = registry._revision = replace(revision, filename="act.pdf", actual_format="pdf")
    page = Page(number=1, width=200, height=200, content_type="scanned", method="ocr", coverage=1)
    text = Block(
        block_id="page-1",
        reading_order=0,
        page_number=1,
        source_address="page:1",
        raw_text="Test 42",
        corrected_text="Test 42",
        quality_flags=("ocr_gap",),
    )
    report = Result(
        stages=(
            Stage(name="extraction", status="completed"),
            Stage(name="ocr", status="completed"),
            Stage(name="pdf_validation", status="completed"),
            Stage(name="paddle", status="completed"),
            Stage(name="deepseek", status="completed"),
            Stage(name="qwen", status="completed"),
        )
    )
    doc = Document(
        document_id=revision.document_id,
        filename=revision.filename,
        actual_format="pdf",
        original_sha256=revision.sha256,
        pages=(page,),
    )
    stream = BytesIO()
    write_artifact(stream, BytesIO(original), doc, [text], report)
    stream.seek(0)
    result_id = store.save(revision.revision_id, stream)
    assert result_id in registry.saved_results
    assert registry.saved_results[result_id]["successful"] is not False


def test_store_rejects_client_operator_verified() -> None:
    """Отклоняет поддельное подтверждение оператора при загрузке клиентского артефакта."""
    raw = "Платёж проведён через бaнк."
    original_bytes = raw.encode("utf-8")
    store, registry, revision = _make_memory_store(original_bytes)
    report = _full_report()
    box = BoundingBox(left=0, top=0, right=100, bottom=20)
    reading = Reading(
        text="Платёж проведён через бaнк.",
        bounding_box=box,
        preparation=Preparation(dpi=300),
        confidence=0.55,
        uncertain=False,
    )
    unverified_block = Block(
        block_id="b1",
        reading_order=0,
        page_number=1,
        bounding_box=box,
        raw_text=raw,
        corrected_text=raw,
        readings=(reading,),
    )
    page = Page(number=1, width=200, height=200, content_type="scanned", method="ocr", coverage=1.0)
    doc, stream = _build_artifact(original_bytes, revision.document_id, [unverified_block], report, pages=(page,))
    DocumentStore.validate(doc, BytesIO(original_bytes), stream, report)

    verified_block = unverified_block.model_copy(
        update={
            "corrected_text": "Платёж проведён через AБВ-Банк.",
            "corrections": (
                Correction(
                    offset=22,
                    original="бaнк",
                    replacement="AБВ-Банк",
                    method="operator_review",
                    accepted=True,
                ),
            ),
            "quality_flags": ("operator_verified",),
        }
    )
    v_doc, v_stream = _build_artifact(original_bytes, revision.document_id, [verified_block], report, pages=(page,))
    with pytest.raises(ValueError):
        DocumentStore.validate(v_doc, BytesIO(original_bytes), v_stream, report)
    v_stream.seek(0)
    with pytest.raises(ValueError):
        store.save(revision.revision_id, v_stream)
    assert not registry.saved_results


def test_extract_review_items_returns_short_fragment_not_full_page(monkeypatch) -> None:
    """Возвращает короткое спорное предложение, а не всю страницу целиком."""
    monkeypatch.setattr(document_admin.guard, "_candidates", lambda word: ())
    sentences = [f"Предложение номер {i} содержит обычный текст без каких-либо ошибок." for i in range(1, 13)]
    sentences[5] = "Шестое предложение содержит спорное слово бaнк в середине текста."
    full_page = " ".join(sentences)
    assert len(full_page) > 700

    block = Block(
        block_id="page-1-block-1",
        reading_order=0,
        page_number=3,
        raw_text=full_page,
        corrected_text=full_page,
        quality_flags=("correction_uncertain",),
    )
    items = document_admin._extract_review_items(block)
    assert len(items) == 1
    item = items[0]
    assert item["block_id"] == "page-1-block-1"
    assert item["page_number"] == 3
    assert item["reason"] == "correction_uncertain"
    assert item["item_id"] == f"page-1-block-1:{item['span_start']}:{item['span_end']}"
    assert len(item["suggested_text"]) < 150
    assert len(item["suggested_text"]) < len(full_page) // 4
    assert "бaнк" in item["suggested_text"]
    assert "бaнк" in item["recognized_text"]
    assert full_page[item["span_start"] : item["span_end"]] == item["suggested_text"]

    # Длинный абзац без точек также обрезается до короткого окна по границам слов.
    long_line = ("слово " * 80) + "ошибкa " + ("текст " * 80)
    long_block = Block(
        block_id="page-2-block-1",
        reading_order=1,
        page_number=4,
        raw_text=long_line,
        corrected_text=long_line,
        quality_flags=("correction_uncertain",),
    )
    long_items = document_admin._extract_review_items(long_block)
    assert len(long_items) == 1
    assert len(long_items[0]["suggested_text"]) <= 260
    assert "ошибкa" in long_items[0]["suggested_text"]
    assert long_line[long_items[0]["span_start"] : long_items[0]["span_end"]] == long_items[0]["suggested_text"]

    # Спорная строка OCR также выделяется коротким фрагментом.
    box = BoundingBox(left=0, top=0, right=100, bottom=20)
    ocr_text = "Первое чистое предложение. Второе предложение со сложной строкой OCR. Третье чистое предложение."
    ocr_block = Block(
        block_id="ocr-b1",
        reading_order=2,
        page_number=5,
        bounding_box=box,
        raw_text=ocr_text,
        corrected_text=ocr_text,
        quality_flags=("ocr_uncertain",),
        readings=(
            Reading(
                text="со сложной строкой OCR",
                bounding_box=box,
                preparation=Preparation(dpi=300),
                confidence=0.61,
                uncertain=True,
            ),
        ),
    )
    ocr_items = document_admin._extract_review_items(ocr_block)
    assert len(ocr_items) == 1
    assert ocr_items[0]["reason"] == "ocr_uncertain"
    assert ocr_items[0]["page_number"] == 5
    assert ocr_items[0]["suggested_text"] == "Второе предложение со сложной строкой OCR."


def test_ocr_review_tracks_repeated_readings_through_edits() -> None:
    """Привязывает спорное повторное чтение к его строке с учётом смещений после правок."""
    box = BoundingBox(left=0, top=0, right=100, bottom=20)
    line = Reading(text="100", bounding_box=box, preparation=Preparation(dpi=300), confidence=0.99, uncertain=False)
    uncertain = line.model_copy(update={"uncertain": True})
    block = Block(
        block_id="duplicate", reading_order=0, page_number=1, bounding_box=box,
        raw_text="100\n100", quality_flags=("ocr_uncertain",), readings=(line, uncertain),
    )
    item, = document_admin._extract_review_items(block)
    assert (item["span_start"], item["span_end"]) == (4, 7)
    edited = block.model_copy(update={
        "raw_text": "100\r\n100",
        "normalized_text": "100\n100",
        "corrected_text": "1000\n101",
        "corrections": (
            Correction(offset=0, original="100", replacement="1000", method="rules", accepted=True),
            Correction(offset=5, original="100", replacement="101", method="rules", accepted=True),
        ),
    })
    item, = document_admin._extract_review_items(edited)
    assert (item["span_start"], item["span_end"]) == (5, 8)
    assert (item["recognized_text"], item["suggested_text"]) == ("100", "101")
    missing = block.model_copy(update={"raw_text": "100\n200"})
    assert document_admin._extract_review_items(missing) == []


def test_processor_publishes_uncertain_raw_without_review(tmp_path: Path, monkeypatch) -> None:
    """Сохраняет итоговый RAW-результат и допускает его к индексации без ручного разбора."""
    raw = "Проверка спорного слова бaнк."
    original_bytes = raw.encode("utf-8")
    store, registry, revision = _make_memory_store(original_bytes)

    def fake_extract(path, output, *, document_id, checkpoint_dir, **kwargs):
        data = path.read_bytes()
        doc = Document(
            document_id=document_id,
            filename=path.name,
            actual_format="txt",
            original_sha256=sha256(data).hexdigest(),
        )
        block = Block(
            block_id="b1",
            reading_order=0,
            source_address="line:1",
            raw_text=data.decode("utf-8"),
            corrected_text=data.decode("utf-8"),
            quality_flags=("correction_uncertain",),
        )
        write_artifact(
            output,
            BytesIO(data),
            doc,
            [block],
            _full_report(verify_warnings=("correction_uncertain",)),
        )

    monkeypatch.setattr(processor, "_models", lambda fmt: (tmp_path, tmp_path))
    monkeypatch.setattr(processor, "extract_file", fake_extract)

    saved_id = processor.process(store, revision.revision_id, None, tmp_path / "work")
    assert saved_id in registry.saved_results
    assert registry.saved_results[saved_id]["successful"] is not False


def test_materialize_saves_uncertain_processed_without_review() -> None:
    """Сохраняет PROCESSED-артефакт и готовит его к индексации без статуса needs_review."""
    raw = "Проверка спорного слова бaнк."
    original_bytes = raw.encode("utf-8")
    upload_id = str(uuid4())
    result_id = str(uuid4())

    class _FakeCipher:
        """Возвращает переданные байты без шифрования для имитации _Parts."""

        def decrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
            return data

    class _FakeCursor:
        """Запоминает SQL-операции materialize и отдаёт тестовую строку загрузки."""

        def __init__(self, state: dict) -> None:
            self.state = state
            self.rowcount = 1
            self._rows: list = []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, sql_text: str, params=None) -> None:
            self.state["queries"].append((sql_text, params))
            if "FROM document_registry.uploads" in sql_text:
                self._rows = [self.state["upload_row"]]
            elif "FROM document_registry.upload_chunks" in sql_text:
                self._rows = [(0, b"0" * 12 + self.state["artifact_bytes"])]
            elif "UPDATE document_registry.uploads" in sql_text:
                self.state["updated_to_needs_review"] = "status='needs_review'" in sql_text
                self.rowcount = 1
            elif "UPDATE document_registry.upload_chunks" in sql_text:
                self.state["chunks_cleared"] = True
                self.rowcount = 1

        def fetchone(self):
            return self._rows[0] if self._rows else None

        def __iter__(self):
            return iter(self._rows)

    class _FakeDb:
        """Предоставляет транзакционный контекст и курсоры для materialize."""

        def __init__(self, state: dict) -> None:
            self.state = state

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def cursor(self, *args, **kwargs):
            return _FakeCursor(self.state)

    state: dict = {"queries": [], "updated_to_needs_review": False, "chunks_cleared": False}
    db = _FakeDb(state)
    store, registry, revision = _make_memory_store(original_bytes, db=db, cipher=_FakeCipher())
    report = _full_report(verify_warnings=("correction_uncertain",))
    block = Block(
        block_id="b1",
        reading_order=0,
        source_address="line:1",
        raw_text=raw,
        corrected_text=raw,
        quality_flags=("correction_uncertain",),
    )
    _, artifact_stream = _build_artifact(original_bytes, revision.document_id, [block], report)
    artifact_bytes = artifact_stream.getvalue()
    manifest = Manifest(
        upload_id=upload_id,
        schema_version=2,
        filename="act.txt",
        actual_format="txt",
        processing_state="PROCESSED",
        document_id=revision.document_id,
        original_sha256=sha256(original_bytes).hexdigest(),
        original_size=len(original_bytes),
        artifact_sha256=sha256(artifact_bytes).hexdigest(),
        artifact_size=len(artifact_bytes),
        pipeline_version=PIPELINE_VERSION,
        quality_report=report,
    )
    state["artifact_bytes"] = artifact_bytes
    state["upload_row"] = {
        "upload_id": upload_id,
        "owner_hash": "owner",
        "encrypted_manifest": b"0" * 12 + manifest.model_dump_json().encode("utf-8"),
        "document_id": revision.document_id,
    }

    needs_review = materialize(store, revision.revision_id, result_id)
    assert needs_review is False
    assert state["updated_to_needs_review"] is False
    assert state["chunks_cleared"] is True
    assert registry.saved_results[result_id]["successful"] is not False


def test_confirm_review_applies_multiple_spans_and_strictly_saves(monkeypatch) -> None:
    """Применяет несколько правок в одном блоке справа налево, ставит operator_verified и ставит в очередь."""
    monkeypatch.setattr(document_admin.guard, "_candidates", lambda word: ())
    raw = "Первое слово бaнк в начале. Второе слово счeт в конце."
    original_bytes = raw.encode("utf-8")
    upload_id = str(uuid4())

    class _FakeDb:
        """Имитирует состояние таблицы uploads для confirm_review."""

        def __init__(self) -> None:
            self.revision_exists = True
            self.uploads = [{"upload_id": upload_id, "status": "needs_review", "result_id": None}]
            self.queued_result_id: str | None = None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def cursor(self, *args, **kwargs):
            db = self

            class _Cur:
                rowcount = 1
                _rows: list = []

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def execute(self, sql_text: str, params=None):
                    if "FROM document_registry.revisions" in sql_text:
                        self._rows = [{"?column?": 1}] if db.revision_exists else []
                    elif "SELECT upload_id, status, result_id FROM document_registry.uploads" in sql_text:
                        self._rows = list(db.uploads)
                    elif "UPDATE document_registry.uploads" in sql_text:
                        assert "status='needs_review' AND result_id=%s" in sql_text
                        assert params[1:] == (upload_id, revision.revision_id, old_result_id)
                        if db.cancel_before_update:
                            self.rowcount = 0
                            return
                        db.uploads[0]["status"] = "queued"
                        db.uploads[0]["result_id"] = params[0]
                        db.queued_result_id = params[0]
                        self.rowcount = 1

                def fetchone(self):
                    return self._rows[0] if self._rows else None

                def fetchall(self):
                    return list(self._rows)

            return _Cur()

    db = _FakeDb()
    store, registry, revision = _make_memory_store(original_bytes, db=db)
    block = Block(
        block_id="b1",
        reading_order=0,
        source_address="line:1",
        raw_text=raw,
        corrected_text=raw,
        quality_flags=("correction_uncertain",),
    )
    report = _full_report(verify_warnings=("correction_uncertain",))
    _, stream = _build_artifact(original_bytes, revision.document_id, [block], report)
    old_result_id = store.save(revision.revision_id, stream, allow_review=True)
    db.uploads[0]["result_id"] = old_result_id

    review_items = document_admin._extract_review_items(block)
    assert len(review_items) == 2
    edits = [
        {
            "block_id": review_items[0]["block_id"],
            "span_start": review_items[0]["span_start"],
            "span_end": review_items[0]["span_end"],
            "text": "Первое слово коммерческий банк в начале.",
        },
        {
            "block_id": review_items[1]["block_id"],
            "span_start": review_items[1]["span_start"],
            "span_end": review_items[1]["span_end"],
            "text": "Второе слово расчётный счёт в конце.",
        },
    ]

    with pytest.raises(document_admin.ReviewConflictError):
        document_admin.confirm_review(store, revision.revision_id, edits, str(uuid4()))
    for invalid in (edits[:1], edits * 2, [dict(edits[0], span_end=1), edits[1]]):
        with pytest.raises(ValueError):
            document_admin.confirm_review(store, revision.revision_id, invalid, old_result_id)
    assert list(registry.saved_results) == [old_result_id]
    db.cancel_before_update = True
    with pytest.raises(document_admin.ReviewConflictError):
        document_admin.confirm_review(store, revision.revision_id, edits, old_result_id)
    assert list(registry.saved_results) == [old_result_id]
    db.cancel_before_update = False
    new_result_id = document_admin.confirm_review(store, revision.revision_id, edits, old_result_id)
    assert new_result_id != old_result_id
    assert db.uploads[0]["status"] == "queued"
    assert db.queued_result_id == new_result_id
    assert registry.saved_results[new_result_id]["successful"] is None

    _, new_blocks, new_report = store.read_bundle(revision.revision_id, new_result_id)
    assert len(new_blocks) == 1
    assert new_blocks[0].corrected_text == "Первое слово коммерческий банк в начале. Второе слово расчётный счёт в конце."
    assert "operator_verified" in new_blocks[0].quality_flags
    assert "correction_uncertain" not in new_blocks[0].quality_flags
    assert all(stage.status == "completed" for stage in new_report.stages)

    # Повторный confirm_review на статусе queued возвращает ReviewConflictError (409).
    with pytest.raises(document_admin.ReviewConflictError):
        document_admin.confirm_review(store, revision.revision_id, edits, old_result_id)

    # Отсутствующая редакция возвращает LookupError (404).
    db.revision_exists = False
    with pytest.raises(LookupError):
        document_admin.confirm_review(store, revision.revision_id, edits, old_result_id)


def test_cancel_revision_and_restart() -> None:
    """Проверяет отмену активных статусов, 404/409 и повторный запуск после cancelled."""

    class _CancelDb:
        """Имитирует таблицу uploads для cancel_revision и restart."""

        def __init__(self, rows: list[tuple[str, str]]) -> None:
            self.rows = list(rows)
            self.cancelled_ids: list[str] = []
            self.chunks_cleared: bool = False
            self.restarted_upload: str | None = None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def cursor(self):
            db = self

            class _Cur:
                _rows: list = []

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def execute(self, sql_text: str, params=None):
                    if "SELECT upload_id, status FROM document_registry.uploads" in sql_text:
                        self._rows = list(db.rows)
                    elif "SET status='cancelled'" in sql_text:
                        db.cancelled_ids = list(params[0])
                        db.rows = [
                            (uid, "cancelled" if uid in db.cancelled_ids else status)
                            for uid, status in db.rows
                        ]
                    elif "UPDATE document_registry.upload_chunks" in sql_text:
                        db.chunks_cleared = True
                    elif "SELECT result_id FROM document_registry.processing_results" in sql_text:
                        self._rows = [("res-1",)]
                    elif "SET status='queued'" in sql_text:
                        db.restarted_force_reindex = params[1]
                        db.restarted_upload = params[2]
                        db.rows = [
                            (uid, "queued" if uid == db.restarted_upload else status)
                            for uid, status in db.rows
                        ]

                def fetchall(self):
                    return list(self._rows)

                def fetchone(self):
                    return self._rows[0] if self._rows else None

            return _Cur()

    rev_id = str(uuid4())
    for active_status in ("queued", "needs_review"):
        uid = str(uuid4())
        db = _CancelDb([(uid, active_status)])
        assert document_admin.cancel_revision(db, rev_id) == "cancelled"
        assert db.cancelled_ids == [uid]
        assert db.chunks_cleared is True
        # Отменённую редакцию можно снова поставить в очередь через restart.
        assert document_admin.restart(db, rev_id, reindex=False) == "queued"
        assert db.restarted_upload == uid
        assert db.restarted_force_reindex is False

    # Переиндексация выставляет force_reindex=True.
    reindex_uid = str(uuid4())
    reindex_db = _CancelDb([(reindex_uid, "completed")])
    assert document_admin.restart(reindex_db, rev_id, reindex=True) == "queued"
    assert reindex_db.restarted_upload == reindex_uid
    assert reindex_db.restarted_force_reindex is True

    # Неактивные статусы отклоняются с ValueError (409).
    for inactive_status in ("completed", "failed", "cancelled", "running"):
        db = _CancelDb([(str(uuid4()), inactive_status)])
        with pytest.raises(ValueError):
            document_admin.cancel_revision(db, rev_id)

    # При наличии активной строки running рядом с queued/needs_review отмена отклоняется с ReviewConflictError (409).
    mixed_db = _CancelDb([(str(uuid4()), "running"), (str(uuid4()), "queued")])
    with pytest.raises(document_admin.ReviewConflictError):
        document_admin.cancel_revision(mixed_db, rev_id)
    assert mixed_db.cancelled_ids == []
    assert mixed_db.chunks_cleared is False

    # Отсутствие загрузок редакции даёт LookupError (404).
    with pytest.raises(LookupError):
        document_admin.cancel_revision(_CancelDb([]), rev_id)


def test_document_registry_router_confirm_review_and_cancel_routes(monkeypatch) -> None:
    """Проверяет маршрутизацию confirm-review и cancel, коды ответов, валидацию и аудит."""
    app = FastAPI()
    app.include_router(registry_router_module.router)
    test_user = CurrentUser(
        username="operator",
        role=Role.SUPERADMIN,
        permissions=frozenset({Permission.DOCUMENTS_READ, Permission.DOCUMENTS_WRITE}),
    )
    # Переопределяем зависимость через обход конкретного Depends в роутере.
    for route in registry_router_module.router.routes:
        for dependency in getattr(route, "dependant", SimpleNamespace(dependencies=[])).dependencies:
            if getattr(dependency.call, "__name__", "") == "permission_checker":
                app.dependency_overrides[dependency.call] = lambda: test_user

    @contextmanager
    def fake_session():
        yield Mock()

    audited: list[tuple] = []

    async def fake_audit(actor: str, revision_id: str, action: str, **details) -> None:
        audited.append((actor, revision_id, action, details))

    monkeypatch.setattr(registry_router_module, "_session", fake_session)
    monkeypatch.setattr(registry_router_module, "open_registry_store", lambda db: Mock())
    monkeypatch.setattr(registry_router_module, "_audit_revision", fake_audit)

    revision_id = str(uuid4())
    new_result_id = str(uuid4())
    monkeypatch.setattr(
        registry_router_module,
        "confirm_review",
        lambda store, rev, items, source: new_result_id,
    )
    monkeypatch.setattr(
        registry_router_module,
        "cancel_revision",
        lambda db, rev: "cancelled",
    )

    client = TestClient(app)

    # confirm-review не перехватывается /{operation} и возвращает queued + result_id.
    response = client.post(
        f"/api/documents/registry/{revision_id}/confirm-review",
        json={"review_result_id": revision_id, "items": [{"block_id": "b1", "span_start": 0, "span_end": 5, "text": "текст"}]},
    )
    assert response.status_code == 200
    assert response.json() == {"status": "queued", "result_id": new_result_id}
    assert audited == [
        ("operator", revision_id, "DOCUMENT_REVIEW_CONFIRMED", {"result_id": new_result_id, "items_count": 1})
    ]

    # Неверные границы фрагмента отклоняются Pydantic с 422.
    bad_span = client.post(
        f"/api/documents/registry/{revision_id}/confirm-review",
        json={"review_result_id": revision_id, "items": [{"block_id": "b1", "span_start": 10, "span_end": 5, "text": "текст"}]},
    )
    assert bad_span.status_code == 422
    oversized = {"block_id": "b1", "span_start": 0, "span_end": 5, "text": "я" * 4097}
    assert client.post(
        f"/api/documents/registry/{revision_id}/confirm-review",
        json={"review_result_id": revision_id, "items": [oversized]},
    ).status_code == 422

    # Конфликт статуса при confirm-review даёт 409.
    monkeypatch.setattr(
        registry_router_module,
        "confirm_review",
        Mock(side_effect=document_admin.ReviewConflictError("Не в needs_review")),
    )
    conflict = client.post(
        f"/api/documents/registry/{revision_id}/confirm-review",
        json={"review_result_id": revision_id, "items": [{"block_id": "b1", "span_start": 0, "span_end": 5, "text": "текст"}]},
    )
    assert conflict.status_code == 409

    # cancel возвращает 200 cancelled, 409 при конфликте и 404 при отсутствии.
    cancel_ok = client.post(f"/api/documents/registry/{revision_id}/cancel")
    assert cancel_ok.status_code == 200
    assert audited[-1] == ("operator", revision_id, "DOCUMENT_REVISION_CANCELLED", {})
    assert cancel_ok.json() == {"status": "cancelled"}

    monkeypatch.setattr(registry_router_module, "cancel_revision", Mock(side_effect=ValueError))
    assert client.post(f"/api/documents/registry/{revision_id}/cancel").status_code == 409

    monkeypatch.setattr(registry_router_module, "cancel_revision", Mock(side_effect=LookupError))
    assert client.post(f"/api/documents/registry/{revision_id}/cancel").status_code == 404


def test_confirm_review_empty_ocr_gap_clears_marker_and_saves() -> None:
    """Подтверждение пустой области ocr_gap очищает GAP_MARKER, снимает флаг и сохраняется без ошибки."""
    from src.admin.document_processing.artifacts.presentation import value as presentation_value
    from src.admin.document_processing.contracts.stages import GAP_MARKER
    from src.admin.servers.shared.documents.registry import index_text

    original_bytes = "Основной текст документа.".encode("utf-8")
    upload_id = str(uuid4())

    class _FakeDb:
        """Имитирует таблицу uploads для сценария подтверждения пустой области ocr_gap."""

        def __init__(self) -> None:
            self.uploads = [{"upload_id": upload_id, "status": "needs_review", "result_id": None}]

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def cursor(self, *args, **kwargs):
            db = self

            class _Cur:
                rowcount = 1
                _rows: list = []

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def execute(self, sql_text: str, params=None):
                    if "FROM document_registry.revisions" in sql_text:
                        self._rows = [{"?column?": 1}]
                    elif "SELECT upload_id, status, result_id FROM document_registry.uploads" in sql_text:
                        self._rows = list(db.uploads)
                    elif "UPDATE document_registry.uploads" in sql_text:
                        db.uploads[0]["status"] = "queued"
                        db.uploads[0]["result_id"] = params[0]
                        self.rowcount = 1

                def fetchone(self):
                    return self._rows[0] if self._rows else None

                def fetchall(self):
                    return list(self._rows)

            return _Cur()

    db = _FakeDb()
    store, registry, revision = _make_memory_store(original_bytes, db=db)
    text_block = Block(
        block_id="b1",
        reading_order=0,
        page_number=1,
        source_address="page:1:block:0",
        raw_text="Основной текст документа.",
        corrected_text="Основной текст документа.",
    )
    gap_block = Block(
        block_id="b2",
        reading_order=1,
        page_number=1,
        source_address="page:1:gap:0",
        raw_text=GAP_MARKER,
        quality_flags=("ocr_gap",),
    )
    page = Page(number=1, width=200, height=200, content_type="scanned", method="ocr", coverage=1.0)
    report = _full_report()
    _, stream = _build_artifact(
        original_bytes, revision.document_id, [text_block, gap_block], report, pages=(page,)
    )
    old_result_id = store.save(revision.revision_id, stream, allow_review=True)
    db.uploads[0]["result_id"] = old_result_id

    review_items = document_admin._extract_review_items(gap_block)
    assert len(review_items) == 1
    assert review_items[0]["reason"] == "ocr_gap"
    edits = [
        {
            "block_id": review_items[0]["block_id"],
            "span_start": review_items[0]["span_start"],
            "span_end": review_items[0]["span_end"],
            "text": "",
        }
    ]

    new_result_id = document_admin.confirm_review(store, revision.revision_id, edits, old_result_id)
    assert new_result_id != old_result_id
    assert db.uploads[0]["status"] == "queued"

    _, new_blocks, _ = store.read_bundle(revision.revision_id, new_result_id)
    confirmed_gap = next(block for block in new_blocks if block.block_id == "b2")
    assert confirmed_gap.raw_text == ""
    assert confirmed_gap.corrected_text == ""
    assert "ocr_gap" not in confirmed_gap.quality_flags
    assert "operator_verified" in confirmed_gap.quality_flags
    assert presentation_value(confirmed_gap) == ""
    assert index_text(confirmed_gap) == ""
    assert GAP_MARKER not in index_text(confirmed_gap)
