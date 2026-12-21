"""Проверяет выбор обработки документа и однократную передачу."""

from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from src.admin.client.backend.documents import pipeline as documents
from src.admin.client.backend.documents import processing
from src.admin.client.backend.workstation import concurrency, processor
from src.admin.client.backend.workstation import resources as capacity
from src.admin.client.backend.workstation import settings as profile
from src.admin.document_processing import Block, Document, Result, Stage, write_artifact

_MODEL = "qwen3-4b"


@pytest.mark.parametrize(
    "scenario", ["server", "busy", "overload", "crash", "mismatch", "pending", "success", "network", "rejected"]
)
def test_upload_route(tmp_path, monkeypatch, scenario):
    """Сохраняет оригинал при локальном сбое и не повторяет отправку после сетевой ошибки."""
    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path))
    source = tmp_path / "input.txt"
    source.write_bytes(b"example")
    job = str(uuid4())
    local = scenario in {"success", "network", "rejected"}

    def run(command, *, timeout, cwd):
        assert command[1] == str(source)
        Path(command[-1] + ".progress").write_text("extraction\nstructure\ntables\nquality\n", encoding="ascii")
        if scenario == "crash":
            raise TimeoutError
        document = Document(
            filename="wrong.txt" if scenario == "mismatch" else source.name,
            actual_format="txt",
            document_id=str(uuid4()),
            original_sha256=sha256(source.read_bytes()).hexdigest(),
        )
        block = Block(block_id="b", reading_order=0, raw_text="example", source_address="line:1")
        result = Result(stages=(Stage(name="extraction", status="pending" if scenario == "pending" else "completed"),))
        with source.open("rb") as original, Path(command[-1]).open("wb") as stream:
            write_artifact(stream, original, document, [block], result)

    def send(original, *, upload_id, actual_format, artifact, pipeline_version):
        assert original == source and upload_id == job and actual_format == "txt"
        assert (artifact is not None and artifact.is_file()) == local
        assert pipeline_version == (documents.PIPELINE_VERSION if local else None)
        if scenario == "network":
            raise ConnectionError
        return SimpleNamespace(
            upload_id=job,
            revision_id=str(uuid4()),
            route="extraction",
            status="failed" if scenario == "rejected" else "queued",
        )

    if scenario != "server":
        profile.save(tmp_path, "local", _MODEL, 1)
    resources = Mock(return_value=scenario != "overload")
    monkeypatch.setattr(capacity, "resources_available", resources)
    monkeypatch.setattr(processing.PackageManager, "lease", lambda self, model: nullcontext(tmp_path))
    monkeypatch.setattr(processing, "processor_command", lambda path: ["processor"])
    runner = Mock(side_effect=run)
    monkeypatch.setattr(processor, "run", runner)
    pipeline = Mock()
    pipeline.upload.side_effect = send
    with concurrency.slot(tmp_path) if scenario == "busy" else nullcontext():
        if scenario in {"network", "rejected"}:
            with pytest.raises(ConnectionError if scenario == "network" else ValueError):
                documents.upload(pipeline, source, job, Mock())
        else:
            progress = Mock()
            response = documents.upload(pipeline, source, job, progress)
            stages = [event.args[-1] for event in progress.call_args_list]
            assert stages[0] == "validation"
            if scenario == "success":
                assert stages[1:] == ["extraction", "structure", "tables", "quality", "Передача результата"]
            elif scenario == "server":
                assert stages[1:] == ["Передача оригинала на сервер"]
            assert response["processing_state"] == ("PROCESSED" if local else "RAW")
            assert response["fallback"] == (scenario != "server" and not local)
    assert resources.call_count == int(scenario not in {"server", "busy"})
    assert runner.call_count == int(scenario not in {"server", "busy", "overload"})
    pipeline.upload.assert_called_once()
    if scenario == "overload":
        assert profile.load(tmp_path)["location"] == "local"
        resources.return_value = True
        job = str(uuid4())
        local = True
        assert documents.upload(pipeline, source, job, Mock())["processing_state"] == "PROCESSED"
