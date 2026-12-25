"""Проверяет выбор обработки документа и однократную передачу."""

import sys
import time
from concurrent.futures import CancelledError
from contextlib import contextmanager, nullcontext
from hashlib import sha256
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import psutil
import pytest

from src.admin.client.backend.documents import pipeline as documents
from src.admin.client.backend.documents import processing
from src.admin.client.backend.workstation import concurrency, processor
from src.admin.client.backend.workstation import resources as capacity
from src.admin.client.backend.workstation import settings as profile
from src.admin.document_processing import Block, Document, Result, Stage, write_artifact
from src.admin.document_processing.contracts.upload import Receipt

_MODEL = "qwen3-vl-4b"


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

    def run(command, *, timeout, cwd, cancelled=None):
        assert command[1] == str(source)
        Path(command[-1] + ".progress").write_text("paddle\ndeepseek\nqwen\nextraction\nquality\n", encoding="ascii")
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

    def send(original, *, upload_id, actual_format, artifact, pipeline_version, retry_id, new_upload, on_receipt):
        assert retry_id is None and not new_upload
        on_receipt()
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

    @contextmanager
    def transfer():
        with concurrency.slot(tmp_path):
            # Проверяем отсутствие конкуренции за последний слот во время ожидания сети.
            pass
        yield

    if scenario == "busy":
        with concurrency.slot(tmp_path), pytest.raises(BlockingIOError):
            documents.upload(pipeline, source, job, Mock())
        resources.assert_not_called()
        pipeline.upload.assert_not_called()
        return
    if scenario in {"network", "rejected"}:
        with pytest.raises(ConnectionError if scenario == "network" else ValueError):
            documents.upload(pipeline, source, job, Mock())
    else:
        progress = Mock()
        response = documents.upload(pipeline, source, job, progress, transfer=transfer)
        stages = [event.args[-1] for event in progress.call_args_list]
        assert stages[0] == "validation"
        assert stages.pop() == "Ожидание квитанции"
        assert response["fallback_reason"] == {
            "overload": "resources", "crash": "timeout", "mismatch": "mismatch", "pending": "incomplete",
        }.get(scenario)
        if scenario == "success":
            assert stages[1:] == ["paddle", "deepseek", "qwen", "Передача результата"]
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


@pytest.mark.parametrize("error", [CancelledError(), PermissionError(), OSError(28, "disk"), RuntimeError()])
def test_no_silent_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    """Отмена, запрет доступа, ошибка диска и неизвестный сбой исключают передачу оригинала."""
    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path))
    profile.save(tmp_path, "local", _MODEL, 1)
    source = tmp_path / "test.txt"
    source.write_bytes(b"sample")
    client = Mock()
    monkeypatch.setattr(documents, "process", Mock(side_effect=error))
    with pytest.raises(type(error)):
        documents.upload(client, source, str(uuid4()), Mock())
    client.upload.assert_not_called()


def test_saved_local_keeps_processing_when_peak_exceeds_free_ram(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Сохранённый local обрабатывает файл, если хватает пакета модели и 0,5 ГиБ, даже при большем пике."""
    from src.admin.document_processing.correction.models import QWEN_MODELS

    gib = 1 << 30
    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path))
    profile.save(tmp_path, "local", _MODEL, 1)
    profile.save_benchmark(tmp_path, _MODEL, 12.0, 8 * gib, True)
    source = tmp_path / "input.txt"
    source.write_bytes(b"example")
    job = str(uuid4())
    required = QWEN_MODELS[_MODEL].package_size + gib // 2

    def run(command, *, timeout, cwd, cancelled=None):
        Path(command[-1] + ".progress").write_text("paddle\ndeepseek\nqwen\nextraction\nquality\n", encoding="ascii")
        document = Document(
            filename=source.name,
            actual_format="txt",
            document_id=str(uuid4()),
            original_sha256=sha256(source.read_bytes()).hexdigest(),
        )
        block = Block(block_id="b", reading_order=0, raw_text="example", source_address="line:1")
        result = Result(stages=(Stage(name="extraction", status="completed"),))
        with source.open("rb") as original, Path(command[-1]).open("wb") as stream:
            write_artifact(stream, original, document, [block], result)

    def send(original, *, upload_id, actual_format, artifact, pipeline_version, retry_id, new_upload, on_receipt):
        on_receipt()
        assert artifact is not None and artifact.is_file()
        return SimpleNamespace(
            upload_id=job,
            revision_id=str(uuid4()),
            route="extraction",
            status="queued",
        )

    monkeypatch.setattr(capacity.shutil, "disk_usage", lambda _: SimpleNamespace(free=10 * gib))
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(available=required))
    monkeypatch.setattr(psutil, "cpu_percent", lambda interval: 20)
    monkeypatch.setattr(processing.PackageManager, "lease", lambda self, model: nullcontext(tmp_path))
    monkeypatch.setattr(processing, "processor_command", lambda path: ["processor"])
    monkeypatch.setattr(processor, "run", run)
    pipeline = Mock()
    pipeline.upload.side_effect = send

    response = documents.upload(pipeline, source, job, Mock())
    assert response["processing_state"] == "PROCESSED"
    assert response["fallback"] is False
    assert profile.load(tmp_path)["location"] == "local"


def test_low_disk_rejects_raw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Даже при нехватке памяти малый остаток диска не разрешает переход на сервер."""
    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path))
    profile.save(tmp_path, "local", _MODEL, 1)
    source = tmp_path / "test.txt"
    source.write_bytes(b"sample")
    client = Mock()
    monkeypatch.setattr(capacity.shutil, "disk_usage", lambda _: SimpleNamespace(free=0))
    with pytest.raises(OSError) as caught:
        documents.upload(client, source, str(uuid4()), Mock())
    assert caught.value.errno == 28
    client.upload.assert_not_called()


def test_recovered_receipt_uses_original_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Не приписывает старой квитанции текущее место обработки после смены настроек."""
    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path))
    source = tmp_path / "test.txt"
    source.write_bytes(b"sample")
    client = Mock()
    first = str(uuid4())
    client.upload.return_value = Receipt(
        upload_id=first,
        receipt_id=str(uuid4()),
        manifest_sha256="a" * 64,
        status="queued",
        route="extraction",
        reason="obsolete_pipeline",
        document_id=str(uuid4()),
        revision_id=str(uuid4()),
        original_offset=6,
        artifact_offset=30,
    )
    result = documents.upload(client, source, str(uuid4()), Mock(), retry_id=first)
    assert result["processing_state"] == "PROCESSED"
    assert result["fallback_reason"] == "obsolete_pipeline"
    assert result["upload_id"] == first
    assert client.upload.call_args.kwargs["retry_id"] == first


def test_cancel_ocr_tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """При отмене OCR завершает обработчик и его потомка, освобождает слот и не передаёт RAW."""
    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path))
    profile.save(tmp_path, "local", _MODEL, 1)
    source = tmp_path / "test.txt"
    source.write_bytes(b"sample")
    client = Mock()
    cancelled = Event()
    script = tmp_path / "fake_processor.py"
    script.write_text(
        "import os, pathlib, subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'])\n"
        "pathlib.Path('pids').write_text(f'{os.getpid()} {child.pid}')\n"
        "pathlib.Path(sys.argv[-1] + '.progress').write_text('paddle\\n')\n"
        "time.sleep(15)\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(capacity, "resources_available", lambda *_: True)
    monkeypatch.setattr(processing.PackageManager, "lease", lambda self, model: nullcontext(tmp_path))
    monkeypatch.setattr(processing, "processor_command", lambda _: [sys.executable, str(script)])

    def progress(filename: str, status: str, message: str) -> None:
        if message == "paddle":
            cancelled.set()

    with pytest.raises(CancelledError):
        documents.upload(client, source, str(uuid4()), progress, cancelled=cancelled)
    client.upload.assert_not_called()
    for pid in map(int, (tmp_path / "pids").read_text().split()):
        assert not psutil.pid_exists(pid) or psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
    with concurrency.slot(tmp_path):
        assert cancelled.is_set()


def test_process_forwards_repeated_cascade_stages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Передаёт повтор paddle и deepseek со следующей страницы и не дублирует уже прочитанные строки."""
    source = tmp_path / "scan.pdf"
    source.write_bytes(b"%PDF-1.4\n")
    output = tmp_path / "output.jsonl"
    output.write_bytes(b"{}\n")
    log = Path(str(output) + ".progress")

    def run(command, *, timeout, cwd, cancelled=None):
        assert command[-1] == str(output)
        log.write_text("validation\npaddle\ndeepseek\nqwen\n", encoding="ascii")
        time.sleep(0.7)
        with log.open("a", encoding="ascii") as stream:
            stream.write("paddle\ndeepseek\n")
        time.sleep(0.7)

    monkeypatch.setattr(processing.resources, "resources_available", lambda settings, size: True)
    monkeypatch.setattr(processing.PackageManager, "lease", lambda self, model: nullcontext(tmp_path))
    monkeypatch.setattr(processing, "processor_command", lambda directory: ["processor"])
    monkeypatch.setattr(processing.processor, "run", run)
    document = SimpleNamespace(filename=source.name, actual_format="pdf", warnings=())
    report = SimpleNamespace(
        warnings=(),
        stages=(
            SimpleNamespace(name="paddle", status="completed", warnings=()),
            SimpleNamespace(name="deepseek", status="completed", warnings=()),
            SimpleNamespace(name="qwen", status="completed", warnings=()),
        ),
    )
    monkeypatch.setattr(processing, "read_artifact", lambda stream, original, callback: (document, report, None))
    events: list[str] = []

    result = processing.process(
        tmp_path,
        source,
        output,
        "pdf",
        {"model": _MODEL},
        lambda filename, status, stage: events.append(stage),
    )

    assert result is None
    assert events == ["validation", "paddle", "deepseek", "qwen", "paddle", "deepseek"]


@pytest.mark.parametrize("status", ["cancelled", "needs_review"])
def test_pipeline_handles_cancelled_and_needs_review_receipts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str
) -> None:
    """Не падает при получении квитанции со статусом cancelled или needs_review."""
    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path))
    source = tmp_path / "test.txt"
    source.write_bytes(b"sample")
    job = str(uuid4())
    rev = str(uuid4())
    client = Mock()
    client.upload.return_value = SimpleNamespace(
        upload_id=job,
        revision_id=rev,
        route="extraction",
        status=status,
        artifact_offset=0,
    )
    result = documents.upload(client, source, job, Mock())
    assert result["upload_id"] == job
    assert result["revision_id"] == rev
    assert result["processing_state"] == "RAW"
