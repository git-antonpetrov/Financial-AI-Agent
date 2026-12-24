"""Обслуживает команды настройки рабочей станции и управления установкой моделей."""

from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from src.admin.document_processing.packages.manager import PackageManager, TransferCancelledError

from ..workstation import models
from ..workstation.settings import root_path

router = APIRouter()
ModelId = Literal["qwen3-vl-2b", "qwen3-vl-4b", "qwen3-vl-8b-instruct", "qwen3-vl-8b-thinking"]


class Operation(BaseModel):
    """Ограничивает команды IPC, пути и параметры доверия извне не принимаются."""

    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["diagnose", "save", "install", "repair", "verify", "benchmark", "rollback", "remove", "cancel"]
    location: Literal["local", "server"] = "server"
    model: ModelId = "qwen3-vl-2b"
    transfer_limit: int | None = Field(default=None, ge=1, le=32)
    limit: int = Field(default=1, ge=1, le=32)


class CancelOperation(BaseModel):
    """Принимает идентификатор модели для отмены активной установки."""

    model_config = ConfigDict(extra="forbid", strict=True)
    model: ModelId


@router.get("/api/local/workstation")
def status(request: Request) -> dict[str, Any]:
    """Показывает локальную рекомендацию до авторизации, ничего не устанавливает."""
    root = root_path()
    return models.state(root, PackageManager(root / "packages"), transfers=request.app.state.transfers)


@router.get("/api/local/workstation/progress")
def transfer_progress(request: Request, model: ModelId) -> dict[str, Any]:
    """Возвращает только имя файла и счётчики текущей операции данного sidecar."""
    return request.app.state.transfers.progress(model)


@router.post("/api/local/workstation/cancel")
def cancel_transfer(request: CancelOperation, ipc: Request) -> dict[str, Any]:
    """Запрашивает чистую отмену активной установки модели без повреждения установленных версий."""
    root = root_path()
    manager = PackageManager(root / "packages")
    cancelled = ipc.app.state.transfers.cancel(request.model)
    notice = "Запрошена отмена установки модели" if cancelled else "Активная установка модели не найдена"
    return {
        "cancelled": cancelled,
        "model": request.model,
        "state": models.state(root, manager, notice, transfers=ipc.app.state.transfers),
    }


@router.post("/api/local/workstation")
def change(request: Operation, ipc: Request) -> dict[str, Any]:
    """Публикует изменения только после проверки целостности и контрольного прогона."""
    root = root_path()
    manager = PackageManager(root / "packages")
    action, model = request.action, request.model
    try:
        return models.change(
            ipc.app.state.transfers,
            root,
            manager,
            action,
            model,
            request.location,
            request.limit,
            request.transfer_limit,
        )
    except TransferCancelledError as exc:
        raise HTTPException(409, "Установка модели отменена.") from exc
    except BlockingIOError as exc:
        raise HTTPException(409, "Обработчик занят. Повтори операцию после завершения задания.") from exc
    except Exception as exc:
        if manager.direct and action in {"install", "repair"}:
            raise HTTPException(
                422,
                "Не удалось загрузить или проверить модель. Проверь доступ к Hugging Face и свободное место. "
                "Повтори установку для докачки и проверки SHA-256.",
            ) from exc
        raise HTTPException(422, "Не удалось выполнить операцию. Проверь пакет, доступ и свободное место.") from exc
