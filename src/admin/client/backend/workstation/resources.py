"""Проверяет наличие ресурсов непосредственно перед обработкой."""

import errno
import shutil
from tempfile import gettempdir

from .settings import _GIB


def _disk_available(source_bytes: int) -> bool:
    return shutil.disk_usage(gettempdir()).free >= _GIB + 2 * source_bytes


def require_disk_space(source_bytes: int) -> None:
    """Запрещает смену места обработки при нехватке временного диска."""
    if not _disk_available(source_bytes):
        raise OSError(errno.ENOSPC, "Недостаточно места для локальной обработки")


def resources_available(settings: dict, source_bytes: int) -> bool:
    """Проверяет текущий запас перед файлом независимо от рекомендации первого запуска."""
    import psutil

    from src.admin.document_processing.correction.models import DEEPSEEK, QWEN_MODELS

    model = settings["model"]
    required = QWEN_MODELS[model].package_size + DEEPSEEK.package_size + _GIB

    measured = settings.get("measurement", {})
    if measured.get("model") == model and measured.get("stable"):
        required = max(required, measured["peak"])
    return (
        psutil.virtual_memory().available >= required
        and _disk_available(source_bytes)
        and psutil.cpu_percent(interval=0.2) < 95
    )
