"""Проверяет локальный выбор, общие места и жизненный цикл обработчика."""

from contextlib import contextmanager
from multiprocessing import get_context
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import psutil
import pytest

from src.admin.client.backend.workstation import concurrency, processor, resources, settings
from src.admin.client.backend.workstation import diagnostics as ws


def test_choice(tmp_path: Path):
    """Замер на первом запуске не сохраняет выбор вместо пользователя."""
    assert not settings.load(tmp_path)["configured"]
    assert settings.load(tmp_path)["limit"] == 1
    settings.save_benchmark(tmp_path, "qwen3-4b", 9.2, 2 << 30, True)
    assert not settings.load(tmp_path)["configured"]
    settings.save(tmp_path, "local", "qwen3-4b", 1)
    assert settings.load(tmp_path)["measurement"]["stable"]
    settings.save(tmp_path, "server", "qwen2.5-7b", 2)
    assert not settings.load(tmp_path)["benchmark"]
    assert settings.load(tmp_path)["location"] == "server"
    assert settings.load(tmp_path)["limit"] == 2
    for invalid in (True, 0, 33):
        with pytest.raises(ValueError):
            settings.save(tmp_path, "local", "qwen3-4b", invalid)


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
    assert ws.diagnose(tmp_path)["recommended_model"] == "qwen3-4b"
    assert ws.diagnose(tmp_path)["recommended_location"] == "local"
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(total=16 << 30, available=3400 << 20))
    assert ws.diagnose(tmp_path)["recommended_location"] == "server"
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(total=16 << 30, available=9 << 30))
    settings.save(tmp_path, "local", "qwen3-4b", 1)
    settings.save_benchmark(tmp_path, "qwen3-4b", 200, 4 << 30, True)
    assert ws.diagnose(tmp_path)["recommended_location"] == "server"
    settings.save_benchmark(tmp_path, "qwen3-4b", 10, 4 << 30, True)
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
        settings.save(tmp_path, "local", "qwen3-1.7b", 2)
        assert check() == 0
    assert check() == 0
    with concurrency.slot(tmp_path):
        pass


def test_reduce_limit(tmp_path):
    """Учитывает занятое второе место после освобождения первого."""
    settings.save(tmp_path, "local", "qwen3-4b", 2)
    first = concurrency.slot(tmp_path)
    first.__enter__()
    with concurrency.slot(tmp_path):
        settings.save(tmp_path, "local", "qwen3-4b", 1)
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
    settings.save(tmp_path, "local", "qwen3-4b", 2)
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
    model = "qwen3-4b"
    required = QWEN_MODELS[model][1] + gib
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
        "measurement": {"model": "qwen3-8b", "stable": True, "peak": measured_peak},
    }
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(available=required))
    assert resources.resources_available(unstable_settings, 1024)
    assert resources.resources_available(other_model_settings, 1024)
