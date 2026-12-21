"""Читает характеристики оборудования."""

import platform
from contextlib import suppress
from pathlib import Path


def hardware() -> tuple[str, list[str], str]:
    """Читает модель и набор команд без идентификаторов устройств."""
    fields = {}
    for line in Path("/proc/cpuinfo").read_text().splitlines():
        key, _, value = line.partition(":")
        fields.setdefault(key.strip(), value.strip())
    cpu = fields.get("model name", fields.get("Hardware", platform.processor()))
    flags = fields.get("flags", fields.get("Features", "")).split()
    gpu = ""
    with suppress(OSError):
        gpu = Path("/sys/class/drm/card0/device/driver").resolve(strict=True).name
    return cpu, flags, gpu
