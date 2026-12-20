"""Проверяет резервную обработку с сохранённым оригиналом без внешних моделей и сети."""

from functools import partial
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pytest

from src.admin.servers.rag.workers.documents import processor
from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.servers.shared.documents.registry import Artifact, Registry, Revision
from src.admin.document_processing import Block, Document, Result, Stage, write_artifact


def _report(status: str = "completed") -> Result:
    return Result(
        stages=tuple(
            Stage(name=name, status=status if name == "qwen" else "completed")
            for name in ("extraction", "rules", "sage", "qwen", "verify")
        )
    )


@pytest.fixture
def store():
    data = "документ".encode()
    digest = sha256(data).hexdigest()
    original = Artifact("original", "test", digest, len(data))
    revision = Revision(str(uuid4()), str(uuid4()), digest, "Акт.txt", "txt", original)
    store = Mock(spec=DocumentStore)
    store.registry = Mock(spec=Registry)
    store.registry.original.return_value = revision
    store.registry.artifacts.return_value = []
    store.original.side_effect = lambda _: BytesIO(data)
    store.read.return_value = _report()
    store.validate.side_effect = DocumentStore.validate
    store.save.side_effect = lambda rev, stream, result_id: result_id
    return store


def test_processed_skips_extraction(store, tmp_path):
    """Проверенный результат доступен и на сервере без установленных весов."""
    revision = store.registry.original.return_value.revision_id
    result = str(uuid4())
    assert processor.process(store, revision, result, tmp_path) == result
    store.read.assert_called_once()
    store.original.assert_not_called()
    store.save.assert_not_called()


@pytest.mark.parametrize("result", [None, "incomplete"])
def test_missing_models_wait(store, tmp_path, monkeypatch, result):
    """Запрещает индексацию старого результата без Qwen при нехватке компонентов."""
    monkeypatch.setenv("DOCUMENT_OCR_DIR", str(tmp_path / "missing"))
    store.read.return_value = _report("skipped")
    with pytest.raises(processor.ResourcesUnavailable):
        processor.process(store, store.registry.original.return_value.revision_id, result, tmp_path)
    store.original.assert_not_called()
    store.save.assert_not_called()


def _extract(path, output, *, document_id, checkpoint_dir, status="completed", **kwargs):
    assert path.name == "Акт.txt"
    assert checkpoint_dir.name == "checkpoints"
    data = path.read_bytes()
    document = Document(
        document_id=document_id, filename=path.name, actual_format="txt", original_sha256=sha256(data).hexdigest()
    )
    block = Block(
        block_id="b", reading_order=0, raw_text=data.decode(), corrected_text=data.decode(), source_address="line:1"
    )
    write_artifact(output, BytesIO(data), document, [block], _report(status))


def test_resume_after_save_and_reprocess(store, tmp_path: Path, monkeypatch):
    """Сбой после сохранения не порождает второй результат. Новое задание получает другой ID."""
    revision = store.registry.original.return_value.revision_id
    work = tmp_path / "work"
    monkeypatch.setattr(processor, "_models", lambda fmt: (tmp_path, tmp_path))
    monkeypatch.setattr(processor, "extract_file", _extract)
    first = processor.process(store, revision, None, work)
    store.registry.artifacts.side_effect = lambda rev, rid: [object()] if rid == first else []
    assert processor.process(store, revision, None, work) == first
    store.original.assert_called_once_with(revision)
    store.validate.assert_called_once()
    store.save.assert_called_once()
    assert processor.process(store, revision, None, work, job_id="second") != first
    assert store.save.call_count == 2
    assert not list(work.iterdir())


def test_incomplete_raw_is_not_published(store, tmp_path, monkeypatch):
    """Отклоняет сохранение локально полученного артефакта с пропущенным этапом."""
    monkeypatch.setattr(processor, "_models", lambda fmt: (tmp_path, tmp_path))
    monkeypatch.setattr(processor, "extract_file", partial(_extract, status="skipped"))
    with pytest.raises(ValueError, match="проверки"):
        processor.process(store, store.registry.original.return_value.revision_id, None, tmp_path / "work")
    store.save.assert_not_called()
