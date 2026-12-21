"""Читает характеристики оборудования."""

from contextlib import suppress


def hardware() -> tuple[str, list[str], str]:
    """Читает модель и набор команд без идентификаторов устройств."""
    import ctypes
    import winreg

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
        cpu = winreg.QueryValueEx(key, "ProcessorNameString")[0]
    present = ctypes.windll.kernel32.IsProcessorFeaturePresent
    flags = [name for code, name in ((10, "sse2"), (39, "avx"), (40, "avx2"), (19, "neon")) if present(code)]
    gpu = ""
    with (
        suppress(OSError),
        winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0000",
        ) as key,
    ):
        gpu = winreg.QueryValueEx(key, "DriverDesc")[0]
    return cpu.strip(), flags, gpu
