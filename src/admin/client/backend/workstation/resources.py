"""Проверяет наличие ресурсов непосредственно перед обработкой."""

import shutil
from tempfile import gettempdir

from .settings import _GIB


def resources_available(settings: dict, source_bytes: int) -> bool:
    """Проверяет текущий запас перед файлом независимо от рекомендации первого запуска."""
    import psutil

    from src.admin.document_processing.correction.models import QWEN_MODELS

    model = settings["model"]
    peak = QWEN_MODELS[model][1] + _GIB
    measured = settings.get("measurement", {})
    if measured.get("model") == model and measured.get("stable"):
        peak = max(peak, measured["peak"])
    return (
        psutil.virtual_memory().available >= peak + 2 * _GIB
        and shutil.disk_usage(gettempdir()).free >= _GIB + 2 * source_bytes
        and psutil.cpu_percent(interval=0.2) < 95
    )
