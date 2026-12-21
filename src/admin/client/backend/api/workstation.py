"""Обслуживает команды настройки рабочей станции."""

from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from src.admin.document_processing.packages.manager import PackageManager

from ..workstation import models
from ..workstation.settings import root_path

router = APIRouter()
ModelId = Literal["qwen3-1.7b", "qwen3-4b", "qwen2.5-7b", "qwen3-8b"]


class Operation(BaseModel):
    """Ограничивает команды IPC, пути и параметры доверия извне не принимаются."""

    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["diagnose", "save", "install", "repair", "verify", "benchmark", "rollback", "remove"]
    location: Literal["local", "server"] = "server"
    model: ModelId = "qwen3-1.7b"
    transfer_limit: int | None = Field(default=None, ge=1, le=32)
    limit: int = Field(default=1, ge=1, le=32)


@router.get("/api/local/workstation")
def status() -> dict:
    """Показывает локальную рекомендацию до авторизации, ничего не устанавливает."""
    root = root_path()
    return models.state(root, PackageManager(root / "packages"))


@router.get("/api/local/workstation/progress")
def transfer_progress(request: Request, model: ModelId) -> dict:
    """Возвращает только имя файла и счётчики текущей операции данного sidecar."""
    return request.app.state.transfers.progress(model)


@router.post("/api/local/workstation")
def change(request: Operation, ipc: Request) -> dict:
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
