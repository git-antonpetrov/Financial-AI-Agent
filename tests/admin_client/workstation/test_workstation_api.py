"""Проверяет настройки и установку моделей."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.admin.client.backend.api import workstation as api
from src.admin.client.backend.workstation import benchmark as control
from src.admin.client.backend.workstation import concurrency, diagnostics, models, processor
from src.admin.client.backend.workstation import resources as capacity
from src.admin.client.backend.workstation import settings as profile

_PATH = "/api/local/workstation"
_MODEL = "qwen3-4b"


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Изолирует изменения настроек и исключает привязку к ресурсам тестовой машины."""
    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path))
    monkeypatch.setattr(diagnostics, "diagnose", lambda root: {})
    app = FastAPI()
    app.state.transfers = models.ModelTransfers()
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


@pytest.mark.parametrize("failure", [False, True])
def test_transfer_progress(client, tmp_path, monkeypatch, failure):
    """Проверяет видимость прогресса в IPC до завершения установки и очистку при отказе."""
    monkeypatch.delenv("FAA_MODELS_SOURCE", raising=False)
    monkeypatch.delenv("FAA_MODELS_PUBLIC_KEY", raising=False)
    profile.save(tmp_path, "local", _MODEL, 2)
    started, finish = Event(), Event()
    progress = _PATH + "/progress"
    request = {"action": "install", "model": _MODEL}

    def install(self, model, check):
        """Удерживает загрузку до опроса через второй запрос."""
        self.progress("qwen.gguf", 100, 400)
        started.set()
        assert finish.wait(10)
        if failure:
            raise ValueError("internal details")
        check(tmp_path)

    def benchmark(root, model, directory):
        """Проверяет переход к тесту обработчика перед активацией."""
        assert client.get(progress, params={"model": model}).json() == {"file": "", "received": 0, "total": 0}

    monkeypatch.setattr(api.PackageManager, "install", install)
    monkeypatch.setattr(models, "run_benchmark", benchmark)
    with ThreadPoolExecutor(max_workers=1) as worker:
        result = worker.submit(client.post, _PATH, json=request)
        try:
            assert started.wait(10)
            assert client.post(_PATH, json=request).status_code == 409
            assert client.get(progress, params={"model": _MODEL}).json() == {
                "file": "qwen.gguf",
                "received": 100,
                "total": 400,
            }
            assert client.get(progress, params={"model": "qwen3-8b"}).json() == {}
            assert client.get(progress, params={"model": "unknown"}).status_code == 422
        finally:
            finish.set()
        response = result.result(timeout=10)
    assert response.status_code == (422 if failure else 200)
    if failure:
        assert "internal details" not in response.text and "SHA-256" in response.text
    assert client.get(progress, params={"model": _MODEL}).json() == {}


@pytest.mark.parametrize("action", ["install", "repair", "rollback"])
def test_pre_activation_check(client, tmp_path, monkeypatch, action):
    """Проверяет лимит и отказ от активации без успешного прогона."""

    def update(self, model, check):
        assert model == _MODEL
        check(tmp_path)

    def run(command, *, timeout, cwd):
        assert command[1] == "--benchmark"
        with pytest.raises(BlockingIOError), concurrency.slot(tmp_path):
            pytest.fail("Контрольный прогон не занял слот")
        Path(command[-1]).write_text('{"stable":false}')
        return 1.0, 200

    monkeypatch.setattr(api.PackageManager, "rollback" if action == "rollback" else "install", update)
    monkeypatch.setattr(control, "processor_command", lambda path: ["processor"])
    monkeypatch.setattr(processor, "run", run)
    request = {"action": action, "model": _MODEL}
    with concurrency.slot(tmp_path):
        assert client.post(_PATH, json=request).status_code == 409
    assert client.post(_PATH, json=request).status_code == 422
    assert client.get(_PATH).json()["measurement"]["stable"] is False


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
    monkeypatch.setattr(capacity.shutil, "disk_usage", lambda path: SimpleNamespace(free=free))
    assert capacity.resources_available(settings, 1024) == (failure is None)
