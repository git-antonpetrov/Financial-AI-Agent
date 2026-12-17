"""Проверяет команды станции и маршрут каждой загрузки на границе с обработчиком."""

from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from src.admin_client.backend import workstation_api as api
from src.document_processing import Block, Document, Result, Stage, write_artifact

_PATH = "/api/local/workstation"
_MODEL = "qwen3-4b"


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Изолирует изменения настроек и исключает привязку к ресурсам тестовой машины."""
    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path))
    monkeypatch.setattr(api.station, "diagnose", lambda root: {})
    app = FastAPI()
    app.include_router(api.router)
    with TestClient(app) as test_client:
        yield test_client


def test_first_choice(client):
    """Ограничивает параметры, принимаемые от локального интерфейса."""
    initial = client.get(_PATH).json()
    assert not initial["configured"] and initial["limit"] == 1 and initial["location"] == "server"
    settings = {"action": "save", "location": "local", "model": _MODEL, "limit": 2}
    for invalid in ({"limit": 0}, {"limit": True}, {"limit": 33}, {"model": "external"}, {"directory": ".."}):
        assert client.post(_PATH, json=settings | invalid).status_code == 422
    assert not client.get(_PATH).json()["configured"]
    assert client.post(_PATH, json=settings).status_code == 200
    state = client.get(_PATH).json()
    assert state["configured"] and state["model"] == _MODEL and state["location"] == "local" and state["limit"] == 2


@pytest.mark.parametrize("action", ["install", "repair", "rollback"])
def test_pre_activation_check(client, tmp_path, monkeypatch, action):
    """Проверяет лимит и отказ от активации без успешного прогона."""

    def update(self, model, check):
        assert model == _MODEL
        check(tmp_path)

    def run(command, *, timeout, cwd):
        assert command[1] == "--benchmark"
        with pytest.raises(BlockingIOError), api.station.slot(tmp_path):
            pytest.fail("Контрольный прогон не занял слот")
        Path(command[-1]).write_text('{"stable":false}')
        return 1.0, 200

    monkeypatch.setattr(api.PackageManager, "rollback" if action == "rollback" else "install", update)
    monkeypatch.setattr(api, "processor_command", lambda path: ["processor"])
    monkeypatch.setattr(api.station, "run", run)
    request = {"action": action, "model": _MODEL}
    with api.station.slot(tmp_path):
        assert client.post(_PATH, json=request).status_code == 409
    assert client.post(_PATH, json=request).status_code == 422
    assert client.get(_PATH).json()["measurement"]["stable"] is False


@pytest.mark.parametrize(
    "scenario", ["server", "busy", "overload", "crash", "mismatch", "pending", "success", "network", "rejected"]
)
def test_upload_route(client, tmp_path, monkeypatch, scenario):
    """Сохраняет оригинал при локальном сбое и не повторяет отправку после сетевой ошибки."""
    source = tmp_path / "input.txt"
    source.write_bytes(b"example")
    job = str(uuid4())
    local = scenario in {"success", "network", "rejected"}

    def run(command, *, timeout, cwd):
        assert command[1] == str(source)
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
        assert pipeline_version == (api.PIPELINE_VERSION if local else None)
        if scenario == "network":
            raise ConnectionError
        return SimpleNamespace(
            upload_id=job, route="extraction", status="failed" if scenario == "rejected" else "queued"
        )

    if scenario != "server":
        api.station.save(tmp_path, "local", _MODEL, 1)
    resources = Mock(return_value=scenario != "overload")
    monkeypatch.setattr(api.station, "resources_available", resources)
    monkeypatch.setattr(api.PackageManager, "lease", lambda self, model: nullcontext(tmp_path))
    monkeypatch.setattr(api, "processor_command", lambda path: ["processor"])
    runner = Mock(side_effect=run)
    monkeypatch.setattr(api.station, "run", runner)
    pipeline = Mock()
    pipeline.upload_document_v2.side_effect = send
    with api.station.slot(tmp_path) if scenario == "busy" else nullcontext():
        if scenario in {"network", "rejected"}:
            with pytest.raises(ConnectionError if scenario == "network" else ValueError):
                api.upload(pipeline, source, job, Mock())
        else:
            response = api.upload(pipeline, source, job, Mock())
            assert response["processing_state"] == ("PROCESSED" if local else "RAW")
            assert response["fallback"] == (scenario != "server" and not local)
    assert resources.call_count == int(scenario not in {"server", "busy"})
    assert runner.call_count == int(scenario not in {"server", "busy", "overload"})
    pipeline.upload_document_v2.assert_called_once()
    if scenario == "overload":
        assert api.station.load(tmp_path)["location"] == "local"
        resources.return_value = True
        job = str(uuid4())
        local = True
        assert api.upload(pipeline, source, job, Mock())["processing_state"] == "PROCESSED"


@pytest.mark.parametrize("failure", ["ram", "disk", "cpu", "benchmark", None])
def test_live_resources(monkeypatch, failure):
    """Учитывает пик памяти выбранной модели, временные файлы и текущую загрузку."""
    import psutil

    gib = 1 << 30
    settings = {"model": _MODEL, "measurement": {"model": _MODEL, "stable": True, "peak": 6 * gib}}
    ram = {"ram": 2, "benchmark": 7}.get(failure, 10) * gib
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(available=ram))
    monkeypatch.setattr(psutil, "cpu_percent", lambda interval: 99 if failure == "cpu" else 40)
    free = gib if failure == "disk" else 3 * gib
    monkeypatch.setattr(api.station.shutil, "disk_usage", lambda path: SimpleNamespace(free=free))
    assert api.station.resources_available(settings, 1024) == (failure is None)
