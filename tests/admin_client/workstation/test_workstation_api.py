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
_MODEL = "qwen3-vl-4b"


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
    assert [item["id"] for item in initial["models"]] == [
        "qwen3-vl-2b",
        "qwen3-vl-4b",
        "qwen3-vl-8b-instruct",
        "qwen3-vl-8b-thinking",
    ]
    settings = {"action": "save", "location": "local", "model": _MODEL, "limit": 2}
    for invalid in (
        {"limit": 0},
        {"limit": True},
        {"limit": 33},
        {"model": "external"},
        {"model": "qwen3-1.7b"},
        {"model": "qwen3-4b"},
        {"model": "qwen2.5-7b"},
        {"model": "qwen3-8b"},
        {"model": "qwen3-8b-instruct"},
        {"model": "qwen3-8b-thinking"},
        {"model": "deepseek"},
        {"model": "paddle"},
        {"directory": ".."},
    ):
        assert client.post(_PATH, json=settings | invalid).status_code == 422
    assert not client.get(_PATH).json()["configured"]
    assert client.post(_PATH, json=settings).status_code == 200
    state = client.get(_PATH).json()
    assert state["configured"] and state["model"] == _MODEL and state["location"] == "local" and state["limit"] == 2


@pytest.mark.parametrize("model", ["qwen3-vl-2b", "qwen3-vl-4b", "qwen3-vl-8b-instruct", "qwen3-vl-8b-thinking"])
def test_save_accepts_cascade_models(client, model: str) -> None:
    """Сохраняет каждый идентификатор из каталога каскада."""
    response = client.post(_PATH, json={"action": "save", "location": "server", "model": model, "limit": 1})
    assert response.status_code == 200
    assert client.get(_PATH).json()["model"] == model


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
            assert client.get(progress, params={"model": "qwen3-vl-8b-thinking"}).json() == {}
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


@pytest.mark.parametrize("failure", ["ram", "disk", "cpu", None])
def test_live_resources(monkeypatch, failure):
    """Проверяет порог ОЗУ выбранной модели, временные файлы и текущую загрузку без учёта пика."""
    import psutil

    from src.admin.document_processing.correction.models import QWEN_MODELS

    gib = 1 << 30
    required = QWEN_MODELS[_MODEL].package_size + gib // 2
    settings = {"model": _MODEL, "measurement": {"model": _MODEL, "stable": True, "peak": 8 * gib}}
    ram = required - 1 if failure == "ram" else required
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(available=ram))
    monkeypatch.setattr(psutil, "cpu_percent", lambda interval: 99 if failure == "cpu" else 40)
    free = gib if failure == "disk" else 3 * gib
    monkeypatch.setattr(capacity.shutil, "disk_usage", lambda path: SimpleNamespace(free=free))
    assert capacity.resources_available(settings, 1024) == (failure is None)


def test_workstation_state_metadata_and_action_matrix(client, monkeypatch) -> None:
    """Возвращает единицы измерения, эффективный выбор и матрицу действий для каждой модели."""
    monkeypatch.setattr(
        diagnostics,
        "diagnose",
        lambda root: {"recommended_location": "local", "recommended_model": _MODEL},
    )
    monkeypatch.setattr(
        api.PackageManager,
        "catalog",
        lambda self: [
            {
                "id": "qwen3-vl-2b",
                "name": "Qwen3 VL 2B Instruct Q4_K_M",
                "size": 1000,
                "installed": True,
                "available": True,
                "provider": "huggingface",
            },
            {
                "id": _MODEL,
                "name": "Qwen3 VL 4B Instruct Q4_K_M",
                "size": 2000,
                "installed": False,
                "available": False,
                "provider": "huggingface",
            },
        ],
    )
    payload = client.get(_PATH).json()
    assert payload["diagnosed_at"].endswith("+00:00")
    assert payload["units"] == {
        "ram": "bytes",
        "disk": "bytes",
        "model_size": "bytes",
        "sample": "seconds",
    }
    assert payload["effective_location"] == "local"
    assert payload["effective_model"] == _MODEL
    assert payload["recommended_model_name"] == "Qwen3 VL 4B Instruct Q4_K_M"

    by_id = {item["id"]: item for item in payload["models"]}
    assert by_id["qwen3-vl-2b"]["size_bytes"] == 1000
    assert by_id["qwen3-vl-2b"]["compatible"] is True
    assert by_id["qwen3-vl-2b"]["ready_for_local"] is True
    assert by_id["qwen3-vl-2b"]["actions_local"] == ["repair", "verify", "benchmark", "rollback", "remove"]
    assert by_id["qwen3-vl-2b"]["actions_server"] == ["verify", "benchmark", "rollback", "remove"]
    assert by_id["qwen3-vl-2b"]["in_progress"] is False
    assert by_id["qwen3-vl-2b"]["cancellable"] is False

    assert by_id[_MODEL]["compatible"] is False
    assert by_id[_MODEL]["ready_for_local"] is False
    assert by_id[_MODEL]["actions_local"] == []
    assert by_id[_MODEL]["actions_server"] == []


def test_workstation_cancel_aborts_install_cleanly(client, tmp_path, monkeypatch) -> None:
    """Прерывает активную установку с HTTP 409, очищает staging и сохраняет прежнее поколение."""
    from src.admin.document_processing.packages import manager as pkg_manager

    monkeypatch.delenv("FAA_MODELS_SOURCE", raising=False)
    monkeypatch.delenv("FAA_MODELS_PUBLIC_KEY", raising=False)
    started, cancelled_sent = Event(), Event()
    packages_root = tmp_path / "packages" / "huggingface" / _MODEL
    active_version = "a" * 32
    active_dir = packages_root / active_version / "files"
    active_dir.mkdir(parents=True)
    (active_dir / "marker.txt").write_text("previous-verified", encoding="utf-8")
    (packages_root / "active").write_text(active_version, encoding="ascii")

    monkeypatch.setattr(pkg_manager, "_verify_processor", lambda: None)
    monkeypatch.setattr(
        pkg_manager.hub_download,
        "files",
        lambda model: {"correction/qwen.gguf": ("https://huggingface.co/test/qwen.gguf", "b" * 64)},
    )

    def fake_download(url, digest, path, notify):
        """Создаёт незавершённый файл в staging и ждёт отмены через API."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.with_name(path.name + ".part").write_bytes(b"partial-bytes")
        notify(100, 1000)
        started.set()
        assert cancelled_sent.wait(5)
        notify(200, 1000)

    monkeypatch.setattr(pkg_manager.hub_download, "download", fake_download)

    with ThreadPoolExecutor(max_workers=1) as worker:
        install_future = worker.submit(client.post, _PATH, json={"action": "install", "model": _MODEL})
        try:
            assert started.wait(5)
            state_during = client.get(_PATH).json()
            entry = next(item for item in state_during["models"] if item["id"] == _MODEL)
            assert entry["in_progress"] is True and entry["cancellable"] is True

            cancel_res = client.post(f"{_PATH}/cancel", json={"model": _MODEL})
            assert cancel_res.status_code == 200
            assert cancel_res.json()["cancelled"] is True
        finally:
            cancelled_sent.set()
        install_res = install_future.result(timeout=5)

    assert install_res.status_code == 409
    assert "отменена" in install_res.json()["detail"].lower()
    assert client.get(f"{_PATH}/progress", params={"model": _MODEL}).json() == {}
    assert not (packages_root / "weights").exists()
    assert (packages_root / "active").read_text(encoding="ascii") == active_version
    assert (active_dir / "marker.txt").read_text(encoding="utf-8") == "previous-verified"

    idle_cancel = client.post(_PATH, json={"action": "cancel", "model": _MODEL})
    assert idle_cancel.status_code == 200 and idle_cancel.json()["cancelled"] is False


def test_workstation_cancel_signed_package_cleans_incoming_and_part(client, tmp_path, monkeypatch) -> None:
    """Отменяет установку подписанного пакета с очисткой incoming и .part, сохраняя active."""
    import base64
    import hashlib
    import json
    import os

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from src.admin.document_processing.packages import manager as pkg_manager

    signing_key = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(signing_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode("ascii")
    source_dir = tmp_path / "signed-source"
    source_dir.mkdir()

    interpreter = "runtime/python.exe" if os.name == "nt" else "runtime/bin/python3"
    blob_parts = [
        (interpreter, b"py-runtime-bytes"),
        ("processor.py", b"print('ok')"),
        ("correction/qwen.gguf", b"gguf-model-data"),
        ("correction/deepseek.gguf", b"deepseek-model-data"),
    ]
    blob = b"".join(content for _, content in blob_parts)
    blob_sha = hashlib.sha256(blob).hexdigest()
    manifest = {
        "schema": 1,
        "target": pkg_manager.target(),
        "model": _MODEL,
        "sha256": blob_sha,
        "files": [
            [name, len(content), hashlib.sha256(content).hexdigest(), False]
            for name, content in blob_parts
        ],
    }
    raw_manifest = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    signature = base64.b64encode(signing_key.sign(raw_manifest)).decode("ascii")
    (source_dir / f"{pkg_manager.target()}-{_MODEL}.json").write_bytes(
        json.dumps({"manifest": manifest, "signature": signature}).encode()
    )
    (source_dir / f"{blob_sha}.bin").write_bytes(blob)

    monkeypatch.setenv("FAA_MODELS_SOURCE", str(source_dir))
    monkeypatch.setenv("FAA_MODELS_PUBLIC_KEY", pub_b64)

    packages_root = tmp_path / "packages" / _MODEL
    active_version = "f" * 32
    active_dir = packages_root / active_version / "files"
    active_dir.mkdir(parents=True)
    (active_dir / "keep.txt").write_text("active-signed", encoding="utf-8")
    (packages_root / "active").write_text(active_version, encoding="ascii")

    started, cancelled_sent = Event(), Event()

    def slow_benchmark(root, model, directory):
        """Останавливает установку на контрольном прогоне до получения отмены."""
        started.set()
        assert cancelled_sent.wait(5)

    monkeypatch.setattr(models, "run_benchmark", slow_benchmark)

    with ThreadPoolExecutor(max_workers=1) as worker:
        install_future = worker.submit(client.post, _PATH, json={"action": "install", "model": _MODEL})
        try:
            assert started.wait(5)
            cancel_res = client.post(f"{_PATH}/cancel", json={"model": _MODEL})
            assert cancel_res.status_code == 200 and cancel_res.json()["cancelled"] is True
        finally:
            cancelled_sent.set()
        install_res = install_future.result(timeout=5)

    assert install_res.status_code == 409
    assert not (packages_root / "incoming").exists()
    assert not (packages_root / f"{blob_sha}.part").exists()
    assert (packages_root / "active").read_text(encoding="ascii") == active_version
    assert (active_dir / "keep.txt").read_text(encoding="utf-8") == "active-signed"


@pytest.mark.parametrize(
    "doc_warnings,report_warnings,stages,expected",
    [
        ((), (), [("extraction", "completed", ()), ("qwen", "pending", ())], "incomplete"),
        ((), ("ocr_uncertain",), [("extraction", "completed", ()), ("ocr", "pending", ())], "incomplete"),
        ((), (), [("extraction", "completed", ()), ("quality", "pending", ())], "incomplete"),
        ((), (), [("extraction", "completed", ()), ("correction", "failed", ("correction_uncertain",))], "incomplete"),
        (("ocr_required",), (), [("extraction", "completed", ()), ("ocr", "pending", ("ocr_uncertain",))], "incomplete"),
        ((), ("ocr_failed",), [("extraction", "completed", ())], "incomplete"),
        ((), (), [("extraction", "completed", ()), ("ocr", "completed", ("ocr_required",))], "incomplete"),
        ((), (), [("extraction", "completed", ()), ("correction", "pending", ())], "incomplete"),
    ],
)
def test_processing_review_pending_vs_critical_fallback(
    tmp_path: Path,
    monkeypatch,
    doc_warnings: tuple[str, ...],
    report_warnings: tuple[str, ...],
    stages: list[tuple[str, str, tuple[str, ...]]],
    expected: str | None,
) -> None:
    """Откатывает локальный результат в RAW при незавершённых стадиях или критическом сбое."""
    from contextlib import contextmanager

    from src.admin.client.backend.documents import processing

    source = tmp_path / "sample.pdf"
    source.write_bytes(b"%PDF-1.4\n")
    output = tmp_path / "output.jsonl"
    output.write_bytes(b"{}\n")

    @contextmanager
    def fake_lease(self, model: str):
        yield tmp_path

    monkeypatch.setattr(processing.resources, "resources_available", lambda settings, size: True)
    monkeypatch.setattr(processing.PackageManager, "lease", fake_lease)
    monkeypatch.setattr(processing, "processor_command", lambda directory: ["processor"])
    monkeypatch.setattr(processing.processor, "run", lambda *args, **kwargs: (0.1, 100))

    document = SimpleNamespace(filename=source.name, actual_format="pdf", warnings=doc_warnings)
    report = SimpleNamespace(
        warnings=report_warnings,
        stages=tuple(SimpleNamespace(name=name, status=status, warnings=warns) for name, status, warns in stages),
    )
    monkeypatch.setattr(processing, "read_artifact", lambda stream, original, cb: (document, report, None))

    result = processing.process(
        tmp_path,
        source,
        output,
        "pdf",
        {"model": _MODEL},
        lambda *args: None,
    )
    assert result == expected


def test_registry_proxy_cancel_and_confirm_review(monkeypatch) -> None:
    """Проверяет проксирование cancel и confirm-review, валидацию тела и порядок маршрутов."""
    import uuid

    from src.admin.client.backend.api import dependencies
    from src.admin.client.backend.api import documents as docs_api

    calls: list[tuple[str, str, dict]] = []

    class FakeResponse:
        def __init__(self, payload: dict) -> None:
            self._payload = payload

        def json(self) -> dict:
            return self._payload

    def fake_document_request(client, method: str, path: str, **options):
        calls.append((method, path, options))
        if path.endswith("/cancel"):
            return FakeResponse({"status": "cancelled"})
        if path.endswith("/confirm-review"):
            return FakeResponse({"status": "queued", "confirmed": len(options["json"]["items"])})
        return FakeResponse({"status": "queued"})

    monkeypatch.setattr(docs_api.documents, "document_request", fake_document_request)

    app = FastAPI()
    app.dependency_overrides[dependencies.remote_client] = lambda: SimpleNamespace()
    app.include_router(docs_api.router)
    revision = uuid.uuid4()

    with TestClient(app) as test_client:
        cancel_res = test_client.post(f"/api/local/documents/registry/{revision}/cancel")
        assert cancel_res.status_code == 200
        assert cancel_res.json() == {"status": "cancelled"}

        confirm_payload = {
            "review_result_id": str(uuid.uuid4()),
            "items": [{"block_id": "blk-1", "span_start": 4, "span_end": 12, "text": "Исправлено"}]
        }
        confirm_res = test_client.post(
            f"/api/local/documents/registry/{revision}/confirm-review",
            json=confirm_payload,
        )
        assert confirm_res.status_code == 200
        assert confirm_res.json() == {"status": "queued", "confirmed": 1}

        bad_res = test_client.post(
            f"/api/local/documents/registry/{revision}/confirm-review",
            json={**confirm_payload, "items": [{"block_id": "", "span_start": -1, "span_end": 5, "text": "x"}]},
        )
        assert bad_res.status_code == 422

        reprocess_res = test_client.post(f"/api/local/documents/registry/{revision}/reprocess")
        assert reprocess_res.status_code == 200
        assert test_client.post(f"/api/local/documents/registry/{revision}/unknown").status_code == 404

    assert calls == [
        ("POST", f"/api/documents/registry/{revision}/cancel", {}),
        ("POST", f"/api/documents/registry/{revision}/confirm-review", {"json": confirm_payload}),
        ("POST", f"/api/documents/registry/{revision}/reprocess", {}),
    ]


@pytest.mark.parametrize(
    "server_status,expected_status,expected_message",
    [
        ("needs_review", "needs_review", "Нужно подтверждение"),
        ("cancelled", "cancelled", "Отменено"),
    ],
)
def test_document_jobs_watch_finishes_on_review_and_cancel(
    server_status: str, expected_status: str, expected_message: str
) -> None:
    """Завершает наблюдение за редакцией без ошибки и ожидания при needs_review и cancelled."""
    import asyncio

    from src.admin.client.backend.documents.jobs import DocumentJobs

    jobs = DocumentJobs()
    job = jobs.register("job-review")
    jobs._revision = lambda revision, generation: {
        "status": server_status,
        "stage": "correction",
        "publication": "unpublished",
    }

    asyncio.run(jobs._watch(job, {"revision_id": "rev-1"}, generation=1))
    assert job.finished_at is not None
    assert job.status == expected_status
    assert job.events[-1]["message"] == expected_message
    assert job.events[-1]["result"]["server_status"] == server_status
