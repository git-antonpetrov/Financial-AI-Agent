"""Читает характеристики оборудования."""

import platform
import subprocess


def hardware() -> tuple[str, list[str], str]:
    """Читает модель и набор команд без идентификаторов устройств."""

    def sysctl(key: str) -> str:
        """Получает один параметр оборудования macOS."""
        return subprocess.check_output(["/usr/sbin/sysctl", "-n", key], timeout=2, text=True).strip()

    cpu = sysctl("machdep.cpu.brand_string")
    flags = (
        ["neon"]
        if platform.machine() == "arm64" and sysctl("hw.optional.neon") == "1"
        else sysctl("machdep.cpu.leaf7_features").lower().split()
    )
    return cpu, flags, "Apple Silicon" if cpu.startswith("Apple M") else ""
