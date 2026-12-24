"""Управляет пакетами моделей, матрицей действий и отслеживанием загрузки."""

from datetime import datetime, timezone
from pathlib import Path
from threading import Event, Lock
from typing import Any

from src.admin.document_processing.packages.manager import PackageManager, TransferCancelledError

from ..documents.limits import descriptor, transfers as transfer_count
from . import concurrency, diagnostics, settings
from .benchmark import benchmark as run_benchmark

WORKSTATION_UNITS: dict[str, str] = {
    "ram": "bytes",
    "disk": "bytes",
    "model_size": "bytes",
    "sample": "seconds",
}


class ModelTransfers:
    """Ведёт прогресс и отмену одновременных загрузок в пределах одного приложения."""

    def __init__(self) -> None:
        """Создаёт пустой реестр загрузок с блокировкой для синхронных маршрутов."""
        self._transfers: dict[str, dict[str, Any]] = {}
        self._cancel_events: dict[str, Event] = {}
        self._lock = Lock()

    def progress(self, model: str) -> dict[str, Any]:
        """Возвращает только имя файла и счётчики текущей операции данного sidecar."""
        with self._lock:
            return dict(self._transfers.get(model, {}))

    def active_models(self) -> set[str]:
        """Возвращает множество идентификаторов моделей с активной загрузкой."""
        with self._lock:
            return set(self._transfers.keys())

    def cancel(self, model: str) -> bool:
        """Помечает активную загрузку модели к отмене и возвращает признак наличия операции."""
        with self._lock:
            event = self._cancel_events.get(model)
            if event is None:
                return False
            event.set()
            return True

    def install(self, root: Path, manager: PackageManager, model: str) -> None:
        """Связывает прогресс и токен отмены с моделью на время установки и очищает их при любом исходе."""
        cancel_event = Event()

        def is_cancelled() -> bool:
            """Проверяет, запрошена ли отмена текущей установки модели."""
            return cancel_event.is_set()

        def report(name: str, received: int, total: int) -> None:
            """Публикует согласованный снимок одной загрузки и прерывает её при отмене."""
            if cancel_event.is_set():
                raise TransferCancelledError("Установка модели отменена.")
            with self._lock:
                self._transfers[model] = dict(file=name, received=received, total=total)

        def benchmark(directory: Path) -> None:
            """Отмечает переход от загрузки к контрольному прогону и учитывает отмену."""
            if cancel_event.is_set():
                raise TransferCancelledError("Установка модели отменена.")
            report("", 0, 0)
            run_benchmark(root, model, directory)

        with self._lock:
            if model in self._transfers:
                raise BlockingIOError
            self._transfers[model] = {}
            self._cancel_events[model] = cancel_event
        try:
            manager.progress = report
            manager.cancel_check = is_cancelled
            manager.install(model, check=benchmark)
        finally:
            manager.cancel_check = None
            with self._lock:
                self._transfers.pop(model, None)
                self._cancel_events.pop(model, None)


def _decorate_model(item: dict[str, Any], active_models: set[str]) -> dict[str, Any]:
    """Добавляет флаги совместимости, готовности и доступных действий для модели."""
    model_id = str(item["id"])
    installed = bool(item["installed"])
    available = bool(item["available"])
    in_progress = model_id in active_models
    actions_local: list[str] = []
    if available:
        actions_local.append("repair" if installed else "install")
    if installed:
        actions_local.extend(["verify", "benchmark", "rollback", "remove"])
    actions_server = ["verify", "benchmark", "rollback", "remove"] if installed else []
    return {
        **item,
        "size_bytes": int(item["size"]),
        "compatible": available,
        "ready_for_local": installed and available,
        "actions_local": actions_local,
        "actions_server": actions_server,
        "in_progress": in_progress,
        "cancellable": in_progress,
    }


def state(
    root: Path,
    manager: PackageManager,
    message: str = "",
    transfers: ModelTransfers | None = None,
) -> dict[str, Any]:
    """Объединяет настройки, рекомендации, диагностику и расширенный каталог моделей."""
    profile = settings.load(root)
    limits = {"local": descriptor(profile["limit"]), "transfer": descriptor(transfer_count(profile))}
    diag = diagnostics.diagnose(root)
    raw_catalog = [item for item in manager.catalog() if item.get("id") in settings._MODELS]
    active_models = transfers.active_models() if transfers is not None else set()
    decorated_models = [_decorate_model(item, active_models) for item in raw_catalog]

    recommended_location = str(diag.get("recommended_location", profile["location"]))
    recommended_model = str(diag.get("recommended_model", profile["model"]))
    effective_location = profile["location"] if profile["configured"] else recommended_location
    effective_model = profile["model"] if profile["configured"] else recommended_model
    recommended_model_name = next(
        (str(item["name"]) for item in decorated_models if item["id"] == recommended_model),
        recommended_model,
    )

    return {
        **profile,
        "limits": limits,
        **diag,
        "diagnosed_at": datetime.now(timezone.utc).isoformat(),
        "units": dict(WORKSTATION_UNITS),
        "effective_location": effective_location,
        "effective_model": effective_model,
        "recommended_model_name": recommended_model_name,
        "models": decorated_models,
        "message": message,
    }


def change(
    transfers: ModelTransfers,
    root: Path,
    manager: PackageManager,
    action: str,
    model: str,
    location: str,
    limit: int,
    transfer_limit: int | None = None,
) -> dict[str, Any]:
    """Публикует изменения только после проверки целостности и контрольного прогона."""
    if action == "cancel":
        cancelled = transfers.cancel(model)
        notice = "Запрошена отмена установки модели" if cancelled else "Активная установка модели не найдена"
        return {**state(root, manager, notice, transfers=transfers), "cancelled": cancelled}
    if action == "save":
        settings.save(root, location, model, limit, transfer_limit=transfer_limit)
    elif action in {"install", "repair", "rollback"}:
        with concurrency.slot(root):
            if action == "rollback":
                manager.rollback(model, check=lambda path: run_benchmark(root, model, path))
            else:
                transfers.install(root, manager, model)
    elif action == "benchmark":
        with concurrency.slot(root), manager.lease(model) as directory:
            run_benchmark(root, model, directory)
    elif action == "verify":
        manager.verify(model)
    elif action == "remove":
        manager.remove(model)
    return state(root, manager, "Операция выполнена" if action != "diagnose" else "", transfers=transfers)
