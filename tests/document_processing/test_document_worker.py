"""Проверяет квоты памяти и изоляцию дочернего обработчика."""

import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from src.admin.document_processing.correction.models import QWEN_MODELS
from src.admin.servers.rag.workers.documents import worker
from src.admin.servers.rag.workers.documents.worker import _headroom, available

_GIB = 1 << 30


@pytest.fixture(autouse=True)
def _reset_identified_model() -> None:
    """Сбрасывает кэш успешного identify между проверками порога."""
    worker._IDENTIFIED = None
    yield
    worker._IDENTIFIED = None


def _required(model: str) -> int:
    """Возвращает порог пакета модели и запаса 0,5 ГиБ."""
    return QWEN_MODELS[model].package_size + _GIB // 2


def _resources(monkeypatch: pytest.MonkeyPatch, memory: int, disk: int = 1 << 30) -> None:
    """Подменяет измерение ОЗУ и свободного места без обращения к хосту и cgroup."""
    monkeypatch.setattr(worker.psutil, "virtual_memory", lambda: SimpleNamespace(available=memory))
    monkeypatch.setattr(worker.shutil, "disk_usage", lambda path: SimpleNamespace(free=disk))
    monkeypatch.setattr(worker, "_headroom", lambda group, available_memory: available_memory)


def test_memory_budget(tmp_path: Path) -> None:
    """Учитывает вытесняемый кэш, не выдавая tmpfs и память хоста за свободные страницы."""
    assert _headroom(tmp_path, 1000) == 1000
    (tmp_path / "memory.max").write_text("3584")
    (tmp_path / "memory.current").write_text("2100")
    stats = tmp_path / "memory.stat"
    stats.write_text("inactive_file 1200\nfile 1600\nshmem 200\n")
    assert _headroom(tmp_path, 4000) == 2684
    assert _headroom(tmp_path, 1800) == 1800
    stats.write_text("inactive_file 1200\nfile 1600\nshmem 800\n")
    assert _headroom(tmp_path, 4000) == 2284


def test_installed_model_threshold(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Берёт порог из пакета установленной модели, включая 8B, и кэширует identify."""
    calls = {"count": 0}

    def identify(_directory: Path):
        """Возвращает установленную 8B без чтения настоящих весов."""
        calls["count"] += 1
        return QWEN_MODELS["qwen3-vl-8b-instruct"]

    monkeypatch.setattr(worker, "identify", identify)
    required = _required("qwen3-vl-8b-instruct")
    assert worker._required_memory() == required
    _resources(monkeypatch, required)
    assert available(tmp_path)
    _resources(monkeypatch, required - 1)
    assert not available(tmp_path)
    assert calls["count"] == 1


def test_missing_model_falls_back_to_4b(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Без установленной модели использует порог 4B, а не 8B."""

    def identify(_directory: Path):
        """Имитирует отсутствие каталога коррекции."""
        raise FileNotFoundError("qwen.gguf")

    monkeypatch.setattr(worker, "identify", identify)
    fallback = _required("qwen3-vl-4b")
    eight = _required("qwen3-vl-8b-instruct")
    assert worker._required_memory() == fallback
    assert fallback < eight
    _resources(monkeypatch, fallback)
    assert available(tmp_path)
    _resources(monkeypatch, fallback - 1)
    assert not available(tmp_path)


def test_identify_error_uses_4b_without_raising(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """При ошибке identify не падает и оставляет запасной порог 4B."""

    def identify(_directory: Path):
        """Имитирует повреждённые веса."""
        raise ValueError("Неверная контрольная сумма qwen.gguf")

    monkeypatch.setattr(worker, "identify", identify)
    required = _required("qwen3-vl-4b")
    _resources(monkeypatch, required)
    assert available(tmp_path)
    _resources(monkeypatch, required - 1)
    assert not available(tmp_path)


def test_worker_environment() -> None:
    """В одноразовом процессе сохраняет пути llama и удаляет ключи до вызова парсеров."""
    subprocess.run(
        [
            sys.executable,
            "-c",
            "import os; from src.admin.document_processing.pipeline.offline import offline; offline(); "
            "assert os.environ['DOCUMENT_POI_HOME'] == 'fixture'; "
            "assert os.environ['FAA_LLAMA_MTMD'] == 'fixture-cli'; "
            "assert os.environ['LD_LIBRARY_PATH'] == 'fixture-lib'; "
            "assert not {'POSTGRES_PASSWORD', 'DATA_ENCRYPTION_KEY', 'REDIS_PASSWORD'}.intersection(os.environ)",
        ],
        env=dict(
            os.environ,
            DOCUMENT_POI_HOME="fixture",
            FAA_LLAMA_MTMD="fixture-cli",
            LD_LIBRARY_PATH="fixture-lib",
            POSTGRES_PASSWORD="sample",
            DATA_ENCRYPTION_KEY="sample",
            REDIS_PASSWORD="sample",
        ),
        check=True,
        timeout=15,
    )


def test_run_once_checks_available_before_rpop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """При нехватке ресурсов не извлекает подсказку из Redis и не открывает БД."""
    from unittest.mock import Mock

    queue = Mock()
    client = Mock()
    connect = Mock(side_effect=AssertionError("connect не должен вызываться при нехватке ресурсов"))
    monkeypatch.setattr(worker, "available", lambda _root: False)
    monkeypatch.setattr(worker, "connect", connect)
    assert worker.run_once(queue, client, tmp_path) is False
    queue.rpop.assert_not_called()
    queue.llen.assert_not_called()
    connect.assert_not_called()
