"""Соединяет локальные настройки, пакет обработчика и подписанную загрузку v2."""

import json
import os
from pathlib import Path
import sys
from threading import Event, Lock, Thread
from tempfile import TemporaryDirectory
from typing import Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from src.admin.document_processing import read_artifact
from src.admin.document_processing.contracts.upload import PIPELINE_VERSION
from src.admin.document_processing.packages.manager import PackageManager, processor_command
from src.admin.document_processing.pipeline.formats import detect_format

from . import workstation as station

router = APIRouter()
_transfers: dict[str, dict] = {}
_transfer_lock = Lock()
ModelId = Literal["qwen3-1.7b", "qwen3-4b", "qwen2.5-7b", "qwen3-8b"]


def root_path() -> Path:
    """Выбирает каталог рабочей станции, общий между процессами и сеансами."""
    if os.name == "nt":
        parent = Path(os.environ.get("PROGRAMDATA", "C:/ProgramData"))
    else:
        parent = Path("/Library/Application Support" if sys.platform == "darwin" else "/var/lib")
    return Path(os.environ.get("FAA_WORKSTATION_ROOT", parent / "Financial-AI-Agent" / "workstation")).resolve()


class Operation(BaseModel):
    """Ограничивает команды IPC, пути и параметры доверия извне не принимаются."""

    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["diagnose", "save", "install", "repair", "verify", "benchmark", "rollback", "remove"]
    location: Literal["local", "server"] = "server"
    model: ModelId = "qwen3-1.7b"
    limit: int = Field(default=1, ge=1, le=32)


def _state(root: Path, manager: PackageManager, message: str = "") -> dict:
    return {**station.load(root), **station.diagnose(root), "models": manager.catalog(), "message": message}


@router.get("/api/local/workstation")
def status() -> dict:
    """Показывает локальную рекомендацию до авторизации, ничего не устанавливает."""
    root = root_path()
    return _state(root, PackageManager(root / "packages"))


@router.get("/api/local/workstation/progress")
def transfer_progress(model: ModelId) -> dict:
    """Возвращает только имя файла и счётчики текущей операции данного sidecar."""
    with _transfer_lock:
        return _transfers.get(model, {})


def _install(root: Path, manager: PackageManager, model: str) -> None:
    """Связывает прогресс с моделью на время установки и очищает его при любом исходе."""

    def report(name: str, received: int, total: int) -> None:
        """Публикует согласованный снимок одной загрузки."""
        with _transfer_lock:
            _transfers[model] = dict(file=name, received=received, total=total)

    def benchmark(directory: Path) -> None:
        """Отмечает переход от загрузки к контрольному прогону."""
        report("", 0, 0)
        _benchmark(root, model, directory)

    with _transfer_lock:
        if model in _transfers:
            raise BlockingIOError
        _transfers[model] = {}
    try:
        manager.progress = report
        manager.install(model, check=benchmark)
    finally:
        with _transfer_lock:
            _transfers.pop(model, None)


def _benchmark(root: Path, model: str, directory: Path) -> None:
    with TemporaryDirectory() as temporary:
        output = Path(temporary) / "report.json"
        command = [*processor_command(directory), "--benchmark", str(output)]
        seconds, peak = station.run(command, timeout=900, cwd=directory)
        stable = json.loads(output.read_text(encoding="utf-8")).get("stable") is True
        station.save_benchmark(root, model, seconds, peak, stable)
        if not stable:
            raise ValueError("Не подтверждена устойчивость пакета")


@router.post("/api/local/workstation")
def change(request: Operation) -> dict:
    """Публикует изменения только после проверки целостности и контрольного прогона."""
    root = root_path()
    manager = PackageManager(root / "packages")
    action, model = request.action, request.model
    try:
        if action == "save":
            station.save(root, request.location, model, request.limit)
        elif action in {"install", "repair", "rollback"}:
            with station.slot(root):
                if action == "rollback":
                    manager.rollback(model, check=lambda path: _benchmark(root, model, path))
                else:
                    _install(root, manager, model)
        elif action == "benchmark":
            with station.slot(root), manager.lease(model) as directory:
                _benchmark(root, model, directory)
        elif action == "verify":
            manager.verify(model)
        elif action == "remove":
            manager.remove(model)
        return _state(root, manager, "Операция выполнена" if action != "diagnose" else "")
    except BlockingIOError as exc:
        raise HTTPException(409, "Обработчик занят. Повтори операцию после завершения задания.") from exc
    except Exception as exc:
        if manager.direct and action in {"install", "repair"}:
            raise HTTPException(
                422, "Не удалось загрузить или проверить модель. Проверь доступ к Hugging Face и свободное место. "
                "Повтори установку для докачки и проверки SHA-256.",
            ) from exc
        raise HTTPException(422, "Не удалось выполнить операцию. Проверь пакет, доступ и свободное место.") from exc


def _process(root: Path, source: Path, output: Path, actual_format: str, settings: dict, progress) -> bool:
    """Проверяет артефакт до отправки. Сетевые ошибки загрузки здесь не перехватываются."""
    with station.slot(root):
        if not station.resources_available(settings, source.stat().st_size):
            return False
        with PackageManager(root / "packages").lease(settings["model"]) as directory:
            stop = Event()
            reported = set()

            def notify(stage: str) -> None:
                if stage not in reported and stage in {"extraction", "structure", "ocr", "tables", "correction",
                                                       "quality", "pdf_validation"}:
                    progress(source.name, "processing", stage)
                    reported.add(stage)

            def monitor() -> None:
                log = output.with_suffix(".jsonl.progress")
                while True:
                    finished = stop.wait(0.3)
                    try:
                        with log.open("rb") as stream:
                            for line in stream.read(4096).splitlines():
                                notify(line.decode("ascii", errors="replace"))
                    except OSError:
                        pass
                    if finished:
                        return

            watcher = Thread(target=monitor, daemon=True)
            watcher.start()
            try:
                station.run([*processor_command(directory), str(source), str(output)], timeout=3600, cwd=directory)
            finally:
                stop.set()
                watcher.join()
        with source.open("rb") as original, output.open("rb") as stream:
            document, report, _ = read_artifact(stream, original, lambda _: None)
        if document.filename != source.name or document.actual_format != actual_format:
            return False
        for stage in report.stages:
            if stage.status == "completed":
                notify(stage.name)
        return all(stage.status in ("completed", "skipped") for stage in report.stages)


def upload(pipeline, source: Path, job: str, progress) -> dict:
    """Отправляет оригинал один раз, явно выбирая RAW или PROCESSED для каждого запроса."""
    with TemporaryDirectory() as temporary:
        artifact = Path(temporary) / "output.jsonl"
        progress(source.name, "processing", "validation")
        actual_format = detect_format(source)
        requested = False
        try:
            root = root_path()
            settings = station.load(root)
            requested = settings["location"] == "local"
            local = requested and _process(root, source, artifact, actual_format, settings, progress)
        except Exception:
            local = False
        mode = "PROCESSED" if local else "RAW"
        progress(source.name, "processing", "Передача результата" if local else "Передача оригинала на сервер")
        receipt = pipeline.upload_document_v2(
            source,
            upload_id=job,
            actual_format=actual_format,
            artifact=artifact if local else None,
            pipeline_version=PIPELINE_VERSION if local else None,
        )
        if receipt.status == "failed":
            raise ValueError("Сервер отклонил обработку документа")
        return {
            "upload_id": receipt.upload_id,
            "revision_id": receipt.revision_id,
            "processing_state": mode,
            "route": receipt.route,
            "fallback": requested and not local,
        }
