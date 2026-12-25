"""Проверяет квоты памяти и цикл исполнения заданий обработчика документов."""

from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from src.admin.document_processing.correction.models import QWEN_MODELS
from src.admin.servers.rag.workers.documents import worker
from src.admin.servers.rag.workers.documents.processor import ResourcesUnavailable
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


def test_run_once_checks_available_before_rpop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """При нехватке ресурсов не извлекает подсказку из Redis и не открывает БД."""
    queue = Mock()
    client = Mock()
    connect = Mock(side_effect=AssertionError("connect не должен вызываться при нехватке ресурсов"))
    monkeypatch.setattr(worker, "available", lambda _root: False)
    monkeypatch.setattr(worker, "connect", connect)
    assert worker.run_once(queue, client, tmp_path) is False
    queue.rpop.assert_not_called()
    queue.llen.assert_not_called()
    connect.assert_not_called()


def _setup_run_once(monkeypatch: pytest.MonkeyPatch, *, upload_id: str, job: SimpleNamespace | None):
    """Настраивает изолированное окружение для проверки run_once без реальных БД и MinIO."""
    db = Mock()
    storage = Mock()
    conns = iter([db, storage])
    monkeypatch.setattr(worker, "available", lambda _root: True)
    monkeypatch.setattr(worker, "connect", lambda: next(conns))
    monkeypatch.setattr(worker, "candidate", Mock(return_value=upload_id))
    monkeypatch.setattr(worker, "claim", Mock(return_value=job))
    monkeypatch.setattr(worker, "supervise", lambda _db, _job: nullcontext())
    monkeypatch.setattr(worker, "open_store", lambda _storage, _client: Mock())
    finish_mock = Mock()
    monkeypatch.setattr(worker, "finish", finish_mock)
    return db, finish_mock


def test_run_once_refills_from_db_and_indexes_on_success(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Пополняет пустой Redis из БД, фиксирует index при успехе и удаляет рабочий каталог."""
    upload_id = str(uuid4())
    job = SimpleNamespace(
        upload=upload_id,
        revision=str(uuid4()),
        result=str(uuid4()),
        generation=str(uuid4()),
        token="lease-1",
    )
    db, finish_mock = _setup_run_once(monkeypatch, upload_id=upload_id, job=job)
    queue = Mock()
    queue.llen.return_value = 0
    queue.rpop.return_value = upload_id
    observed_work: list[bool] = []

    def fake_process(_store, _rev, _res, work: Path, **_kwargs) -> str:
        """Проверяет существование каталога work во время обработки."""
        observed_work.append(work.is_dir())
        (work / "temp.bin").write_bytes(b"data")
        return "new-result-id"

    monkeypatch.setattr(worker, "process", fake_process)
    assert worker.run_once(queue, Mock(), tmp_path) is True
    queue.lpush.assert_called_once_with(worker._QUEUE, upload_id)
    finish_mock.assert_called_once_with(db, job, "index", "new-result-id")
    assert observed_work == [True]
    assert not (tmp_path / upload_id).exists()


def test_run_once_waits_on_resources_unavailable_and_cleans_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Переводит задачу в wait при ResourcesUnavailable и очищает каталог work."""
    upload_id = str(uuid4())
    job = SimpleNamespace(
        upload=upload_id,
        revision=str(uuid4()),
        result=None,
        generation=str(uuid4()),
        token="lease-2",
    )
    db, finish_mock = _setup_run_once(monkeypatch, upload_id=upload_id, job=job)
    queue = Mock()
    queue.llen.return_value = 1
    queue.rpop.return_value = upload_id

    def fail_resources(_store, _rev, _res, work: Path, **_kwargs) -> str:
        """Создаёт временный файл и имитирует нехватку ресурсов."""
        (work / "partial.tmp").write_bytes(b"x")
        raise ResourcesUnavailable("not enough memory")

    monkeypatch.setattr(worker, "process", fail_resources)
    assert worker.run_once(queue, Mock(), tmp_path) is False
    queue.lpush.assert_not_called()
    finish_mock.assert_called_once_with(db, job, "wait")
    assert not (tmp_path / upload_id).exists()


def test_run_once_retries_on_processing_error_and_cleans_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Переводит задачу в retry при ошибке обработки и удаляет временный каталог."""
    upload_id = str(uuid4())
    job = SimpleNamespace(
        upload=upload_id,
        revision=str(uuid4()),
        result=None,
        generation=str(uuid4()),
        token="lease-3",
    )
    db, finish_mock = _setup_run_once(monkeypatch, upload_id=upload_id, job=job)
    queue = Mock()
    queue.llen.return_value = 1
    queue.rpop.return_value = upload_id

    def fail_runtime(_store, _rev, _res, work: Path, **_kwargs) -> str:
        """Создаёт временный файл и имитирует сбой парсера."""
        (work / "broken.tmp").write_bytes(b"y")
        raise RuntimeError("parser crash")

    monkeypatch.setattr(worker, "process", fail_runtime)
    assert worker.run_once(queue, Mock(), tmp_path) is True
    finish_mock.assert_called_once_with(db, job, "retry")
    assert not (tmp_path / upload_id).exists()


def test_main_rejects_placeholder_secrets_in_strict_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    """Отклоняет запуск обработчика документов с шаблонным секретом в строгом режиме."""
    monkeypatch.setenv("STRICT_SECURITY", "true")
    monkeypatch.setenv("REDIS_PASSWORD", "change_this_redis_document_password")
    redis_ctor = Mock(side_effect=AssertionError("Redis не должен создаваться при шаблонном секрете"))
    monkeypatch.setattr(worker, "Redis", redis_ctor)
    with pytest.raises(RuntimeError, match="STRICT_SECURITY"):
        worker.main()
    redis_ctor.assert_not_called()
