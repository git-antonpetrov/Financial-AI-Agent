"""Управляет пакетами моделей и отслеживает загрузку."""

from pathlib import Path
from threading import Lock

from src.admin.document_processing.packages.manager import PackageManager

from ..documents.limits import descriptor, transfers as transfer_count
from . import concurrency, diagnostics, settings
from .benchmark import benchmark as run_benchmark


def state(root: Path, manager: PackageManager, message: str = "") -> dict:
    """Объединяет настройки, рекомендации и каталог моделей."""
    profile = settings.load(root)
    limits = {"local": descriptor(profile["limit"]), "transfer": descriptor(transfer_count(profile))}
    return {**profile, "limits": limits, **diagnostics.diagnose(root), "models": manager.catalog(), "message": message}


class ModelTransfers:
    """Ведёт прогресс одновременных загрузок в пределах одного приложения."""

    def __init__(self) -> None:
        """Создаёт пустой реестр с блокировкой для синхронных маршрутов."""
        self._transfers: dict[str, dict] = {}
        self._lock = Lock()

    def progress(self, model: str) -> dict:
        """Возвращает только имя файла и счётчики текущей операции данного sidecar."""
        with self._lock:
            return self._transfers.get(model, {})

    def install(self, root: Path, manager: PackageManager, model: str) -> None:
        """Связывает прогресс с моделью на время установки и очищает его при любом исходе."""

        def report(name: str, received: int, total: int) -> None:
            """Публикует согласованный снимок одной загрузки."""
            with self._lock:
                self._transfers[model] = dict(file=name, received=received, total=total)

        def benchmark(directory: Path) -> None:
            """Отмечает переход от загрузки к контрольному прогону."""
            report("", 0, 0)
            run_benchmark(root, model, directory)

        with self._lock:
            if model in self._transfers:
                raise BlockingIOError
            self._transfers[model] = {}
        try:
            manager.progress = report
            manager.install(model, check=benchmark)
        finally:
            with self._lock:
                self._transfers.pop(model, None)


def change(
    transfers: ModelTransfers,
    root: Path,
    manager: PackageManager,
    action: str,
    model: str,
    location: str,
    limit: int,
    transfer_limit: int | None = None,
) -> dict:
    """Публикует изменения только после проверки целостности и контрольного прогона."""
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
    return state(root, manager, "Операция выполнена" if action != "diagnose" else "")
