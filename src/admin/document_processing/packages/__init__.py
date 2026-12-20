"""Управляет установкой, проверкой и загрузкой пакетов локальных моделей."""

from .manager import PackageManager, processor_command, target

__all__ = [
    "PackageManager",
    "processor_command",
    "target",
]
