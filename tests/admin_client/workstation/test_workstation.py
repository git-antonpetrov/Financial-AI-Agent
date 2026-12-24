"""Проверяет локальный выбор, общие места и жизненный цикл обработчика."""

from contextlib import contextmanager
from io import BytesIO
from multiprocessing import get_context
import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import psutil
import pytest

from src.admin.client.backend.workstation import concurrency, processor, resources, settings
from src.admin.client.backend.workstation import diagnostics as ws

_PROCESSOR_PATH = Path(__file__).resolve().parents[3] / "scripts" / "workstation" / "processor.py"
_SCAN_TEXT = "Банковский договор\nСумма платежа 12500 рублей"
_CSV_TEXT = "Услуга,Цена\nлереработка,12500"


def test_choice(tmp_path: Path):
    """Замер на первом запуске не сохраняет выбор вместо пользователя."""
    assert not settings.load(tmp_path)["configured"]
    assert settings.load(tmp_path)["limit"] == 1
    settings.save_benchmark(tmp_path, "qwen3-vl-4b", 9.2, 2 << 30, True)
    assert not settings.load(tmp_path)["configured"]
    settings.save(tmp_path, "local", "qwen3-vl-4b", 1)
    assert settings.load(tmp_path)["measurement"]["stable"]
    settings.save(tmp_path, "server", "qwen3-vl-8b-instruct", 2)
    assert not settings.load(tmp_path)["benchmark"]
    assert settings.load(tmp_path)["location"] == "server"
    assert settings.load(tmp_path)["limit"] == 2
    for invalid in (True, 0, 33):
        with pytest.raises(ValueError):
            settings.save(tmp_path, "local", "qwen3-vl-4b", invalid)


@pytest.mark.parametrize("legacy_model", ["qwen3-1.7b", "qwen3-8b-instruct", "qwen3-8b-thinking"])
def test_legacy_model_id_does_not_crash(tmp_path: Path, legacy_model: str) -> None:
    """Старый идентификатор модели в workstation.json возвращает безопасные настройки."""
    (tmp_path / "workstation.json").write_text(
        f'{{"configured": true, "location": "local", "model": "{legacy_model}", "limit": 1, "benchmark": ""}}',
        encoding="utf-8",
    )
    loaded = settings.load(tmp_path)
    assert loaded["model"] == "qwen3-vl-2b"
    assert loaded["configured"] is False


@pytest.mark.parametrize(
    "system,arch,cpu,flags",
    [
        ("Windows", "AMD64", "AMD Ryzen 7 8845HS", ["avx2"]),
        ("Linux", "x86_64", "AMD Ryzen 7", ["avx2"]),
        ("Darwin", "arm64", "Apple M3", ["neon"]),
        ("Linux", "aarch64", "ARMv8", ["asimd"]),
        ("Darwin", "x86_64", "Intel", ["avx2"]),
    ],
)
def test_recommendation(tmp_path, monkeypatch, system, arch, cpu, flags):
    """Проверяет решения на синтетических профилях, включая отказ диагностики."""
    monkeypatch.setattr(ws.platform, "system", lambda: system)
    monkeypatch.setattr(ws.platform, "machine", lambda: arch)
    monkeypatch.setattr(ws, "_cpu", lambda system: (cpu, flags, ""))
    monkeypatch.setattr(ws, "_sample", lambda: 0.1)
    monkeypatch.setattr(psutil, "cpu_count", lambda logical=True: 8)
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(total=16 << 30, available=9 << 30))
    monkeypatch.setattr(ws.shutil, "disk_usage", lambda root: SimpleNamespace(free=100 << 30, total=200 << 30))
    assert ws.diagnose(tmp_path)["disk_total"] == 200 << 30
    assert ws.diagnose(tmp_path)["recommended_model"] == "qwen3-vl-4b"
    assert ws.diagnose(tmp_path)["recommended_location"] == "local"
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(total=16 << 30, available=3400 << 20))
    assert ws.diagnose(tmp_path)["recommended_location"] == "server"
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(total=16 << 30, available=9 << 30))
    settings.save(tmp_path, "local", "qwen3-vl-4b", 1)
    settings.save_benchmark(tmp_path, "qwen3-vl-4b", 200, 4 << 30, True)
    assert ws.diagnose(tmp_path)["recommended_location"] == "server"
    settings.save_benchmark(tmp_path, "qwen3-vl-4b", 10, 4 << 30, True)
    monkeypatch.setattr(ws, "_cpu", lambda system: ("", [], ""))
    assert ws.diagnose(tmp_path)["recommended_location"] == "server"
    assert settings.load(tmp_path)["location"] == "local"
    assert settings.load(tmp_path)["limit"] == 1


def test_lighter_probe():
    assert ws._sample() > 0


def test_slot_across_processes(tmp_path):
    """Второй процесс видит занятое место, аварийное завершение снимает блокировку."""
    code = """
import os,sys
from pathlib import Path
from src.admin.client.backend.workstation import concurrency
try:
    with concurrency.slot(Path(sys.argv[1])):
        os._exit(0)
except BlockingIOError:
    os._exit(42)
"""

    def check():
        return subprocess.run([sys.executable, "-c", code, str(tmp_path)], timeout=15).returncode

    with concurrency.slot(tmp_path):
        assert check() == 42
        settings.save(tmp_path, "local", "qwen3-vl-2b", 2)
        assert check() == 0
    assert check() == 0
    with concurrency.slot(tmp_path):
        pass


def test_reduce_limit(tmp_path):
    """Учитывает занятое второе место после освобождения первого."""
    settings.save(tmp_path, "local", "qwen3-vl-4b", 2)
    first = concurrency.slot(tmp_path)
    first.__enter__()
    with concurrency.slot(tmp_path):
        settings.save(tmp_path, "local", "qwen3-vl-4b", 1)
        first.__exit__(None, None, None)
        with pytest.raises(BlockingIOError), concurrency.slot(tmp_path):
            pytest.fail("Занятое старшее место было пропущено")


def test_child_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("WORKSTATION_PRIVATE", "synthetic")
    code = "import os;assert 'WORKSTATION_PRIVATE' not in os.environ and 'PYTHONPATH' not in os.environ"
    elapsed, peak = processor.run([sys.executable, "-c", code], 10, tmp_path)
    assert elapsed > 0 and peak > 0
    with pytest.raises(RuntimeError):
        processor.run([sys.executable, "-c", "raise SystemExit(3)"], 10)


def test_group_cleanup_denied(monkeypatch):
    """Сохраняет ошибку доступа к группе даже после завершения её лидера."""
    from src.admin.client.backend.platforms import posix_processor

    def denied(pid, sig):
        """Имитирует отсутствие прав на остановку оставшихся потомков."""
        raise PermissionError

    monkeypatch.setattr(posix_processor.os, "killpg", denied, raising=False)
    monkeypatch.setattr(posix_processor.signal, "SIGKILL", 9, raising=False)
    with pytest.raises(PermissionError):
        posix_processor._kill(123)


def test_timeout_cleans_tree(tmp_path, monkeypatch):
    """Убеждается, что дочерняя модель не удерживается после истечения времени."""
    launch = processor.child_process

    @contextmanager
    def check_reaped(*args):
        """До повторного сигнала группе лидер должен быть собран, иначе macOS может вернуть EPERM."""
        with launch(*args) as child:
            try:
                yield child
            finally:
                assert child.returncode is not None

    monkeypatch.setattr(processor, "child_process", check_reaped)
    code = """
import sys,time,subprocess,pathlib
p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'])
pathlib.Path('pid').write_text(str(p.pid))
time.sleep(60)
"""
    with pytest.raises(TimeoutError), concurrency.slot(tmp_path):
        processor.run([sys.executable, "-c", code], 2, tmp_path)
    pid = int((tmp_path / "pid").read_text())
    assert not psutil.pid_exists(pid) or psutil.Process(pid).status() == psutil.STATUS_ZOMBIE


def _compete(root: Path, start, held, results) -> None:
    """Удерживает место, пока второй процесс не сообщит результат попытки."""
    start.wait(timeout=20)
    try:
        with concurrency.slot(root):
            results.put(True)
            held.wait(timeout=20)
    except BlockingIOError:
        results.put(False)
        held.wait(timeout=20)


def test_last_slot_race(tmp_path: Path) -> None:
    """Два независимых клиента одновременно претендуют на последнее место станции."""
    settings.save(tmp_path, "local", "qwen3-vl-4b", 2)
    context = get_context("spawn")
    start, held, results = context.Barrier(2), context.Barrier(2), context.Queue()
    with concurrency.slot(tmp_path):
        clients = [context.Process(target=_compete, args=(tmp_path, start, held, results)) for _ in range(2)]
        for client in clients:
            client.start()
        try:
            assert sorted(results.get(timeout=30) for _ in clients) == [False, True]
        finally:
            for client in clients:
                client.join(timeout=5)
                if client.is_alive():
                    client.kill()
                    client.join()
            results.close()
        assert all(client.exitcode == 0 for client in clients)
        with concurrency.slot(tmp_path):
            pass


def test_resources_available_threshold(monkeypatch) -> None:
    """Проверяет границу ОЗУ «размер модели + 1 ГиБ» и учёт стабильного измерения."""
    from src.admin.document_processing.correction.models import QWEN_MODELS

    gib = 1 << 30
    model = "qwen3-vl-4b"
    from src.admin.document_processing.correction.models import DEEPSEEK

    required = QWEN_MODELS[model].package_size + DEEPSEEK.package_size + gib
    monkeypatch.setattr(resources.shutil, "disk_usage", lambda path: SimpleNamespace(free=10 * gib))
    monkeypatch.setattr(psutil, "cpu_percent", lambda interval: 20)

    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(available=required))
    assert resources.resources_available({"model": model}, 1024)

    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(available=required - 1))
    assert not resources.resources_available({"model": model}, 1024)

    measured_peak = required + gib
    measured_settings = {
        "model": model,
        "measurement": {"model": model, "stable": True, "peak": measured_peak},
    }
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(available=measured_peak))
    assert resources.resources_available(measured_settings, 1024)

    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(available=measured_peak - 1))
    assert not resources.resources_available(measured_settings, 1024)

    unstable_settings = {
        "model": model,
        "measurement": {"model": model, "stable": False, "peak": measured_peak},
    }
    other_model_settings = {
        "model": model,
        "measurement": {"model": "qwen3-vl-8b-thinking", "stable": True, "peak": measured_peak},
    }
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(available=required))
    assert resources.resources_available(unstable_settings, 1024)
    assert resources.resources_available(other_model_settings, 1024)


def _load_signed_processor() -> ModuleType:
    """Загружает processor.py из scripts/workstation и восстанавливает argv, path и окружение."""
    argv = sys.argv[:]
    path = sys.path[:]
    poi_home = os.environ.get("DOCUMENT_POI_HOME")
    spec = importlib.util.spec_from_file_location("workstation_signed_processor", _PROCESSOR_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    finally:
        sys.argv[:] = argv
        sys.path[:] = path
        if poi_home is None:
            os.environ.pop("DOCUMENT_POI_HOME", None)
        else:
            os.environ["DOCUMENT_POI_HOME"] = poi_home
    return module


def _stage(name: str, status: str) -> SimpleNamespace:
    """Собирает стадию артефакта без запуска обработчика."""
    return SimpleNamespace(name=name, status=status)


def _scan_stages(*cascade: str) -> tuple[SimpleNamespace, ...]:
    """Собирает стадии скана: extraction и ocr завершены, каскад задаётся вызывающим кодом."""
    paddle, deepseek, qwen = cascade or ("completed", "completed", "completed")
    return (
        _stage("extraction", "completed"),
        _stage("ocr", "completed"),
        _stage("paddle", paddle),
        _stage("deepseek", deepseek),
        _stage("qwen", qwen),
    )


def _csv_stages(*cascade: str, extraction: str = "completed") -> tuple[SimpleNamespace, ...]:
    """Собирает стадии CSV: каскад по умолчанию пропущен, extraction задаётся отдельно."""
    paddle, deepseek, qwen = cascade or ("skipped", "skipped", "skipped")
    return (
        _stage("extraction", extraction),
        _stage("paddle", paddle),
        _stage("deepseek", deepseek),
        _stage("qwen", qwen),
    )


def _patch_benchmark_io(
    module: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    scan_stages: tuple[SimpleNamespace, ...],
    csv_stages: tuple[SimpleNamespace, ...],
    scan_text: str = _SCAN_TEXT,
    csv_text: str = _CSV_TEXT,
) -> None:
    """Подменяет sample.png, extract_file и read_artifact для контрольного прогона без весов."""
    import src.admin.document_processing as documents

    (tmp_path / "sample.png").write_bytes(b"png")
    monkeypatch.setattr(module, "ROOT", tmp_path)

    def extract_file(source: Path, output: BytesIO, **_kwargs: object) -> None:
        """Пишет пустой артефакт: содержимое задаёт подмена read_artifact."""
        output.write(source.name.encode("ascii"))

    def read_artifact(output: BytesIO, original: object, consume) -> tuple[None, SimpleNamespace, None]:
        """Возвращает заранее заданные стадии и текст для скана или CSV."""
        name = Path(getattr(original, "name")).name
        text = scan_text if name == "scan.png" else csv_text
        stages = scan_stages if name == "scan.png" else csv_stages
        consume(SimpleNamespace(corrected_text=text, raw_text=None))
        return None, SimpleNamespace(stages=stages), None

    monkeypatch.setattr(documents, "extract_file", extract_file)
    monkeypatch.setattr(documents, "read_artifact", read_artifact)


def test_control_run_accepts_csv_cascade_skip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Принимает штатный пропуск каскада для CSV и требует завершённый каскад скана."""
    module = _load_signed_processor()
    _patch_benchmark_io(module, monkeypatch, tmp_path, _scan_stages(), _csv_stages())
    assert module.benchmark() is True
    assert module.accepts_control_run(_csv_stages(), _CSV_TEXT, visual=False) is True
    assert module.accepts_control_run(_scan_stages(), _SCAN_TEXT, visual=True) is True


@pytest.mark.parametrize(
    ("scan_stages", "csv_stages", "scan_text", "csv_text"),
    [
        (_scan_stages("skipped", "skipped", "skipped"), _csv_stages(), _SCAN_TEXT, _CSV_TEXT),
        (_scan_stages(), _csv_stages(extraction="pending"), _SCAN_TEXT, _CSV_TEXT),
        (_scan_stages(), _csv_stages(extraction="failed"), _SCAN_TEXT, _CSV_TEXT),
        (_scan_stages(), _csv_stages("pending", "skipped", "skipped"), _SCAN_TEXT, _CSV_TEXT),
        (
            (_stage("extraction", "pending"), _stage("ocr", "completed"), *_scan_stages()[2:]),
            _csv_stages(),
            _SCAN_TEXT,
            _CSV_TEXT,
        ),
        (_scan_stages(), _csv_stages(), "Банковский договор", _CSV_TEXT),
        (_scan_stages(), _csv_stages(), _SCAN_TEXT, "Услуга,Цена\nлереработка"),
    ],
)
def test_control_run_rejects_incomplete_or_missing_text(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scan_stages: tuple[SimpleNamespace, ...],
    csv_stages: tuple[SimpleNamespace, ...],
    scan_text: str,
    csv_text: str,
) -> None:
    """Отклоняет пропуск каскада на скане, незавершённые стадии и отсутствие контрольного текста."""
    module = _load_signed_processor()
    _patch_benchmark_io(module, monkeypatch, tmp_path, scan_stages, csv_stages, scan_text, csv_text)
    assert module.benchmark() is False
