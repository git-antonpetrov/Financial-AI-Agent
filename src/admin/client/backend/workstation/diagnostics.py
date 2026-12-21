"""Оценивает характеристики станции до запуска обработки."""

import platform
import shutil
import subprocess
from pathlib import Path
from time import perf_counter

from .settings import _GIB, _MODELS, load


def _cpu(system: str) -> tuple[str, list[str], str]:
    """Читает модель и набор команд без идентификаторов устройств."""
    if system == "Windows":
        from ..platforms.windows.hardware import hardware

        return hardware()
    if system == "Darwin":
        from ..platforms.macos.hardware import hardware

        return hardware()
    if system == "Linux":
        from ..platforms.linux.hardware import hardware

        return hardware()
    return "", [], ""


def _sample() -> float:
    """Измеряет рендеринг, преобразование растра, арифметику и копирование памяти."""
    from PIL import Image, ImageDraw

    start = perf_counter()
    image = Image.new("RGB", (1200, 1600), "white")
    draw = ImageDraw.Draw(image)
    for y in range(20, 1560, 32):
        draw.rectangle((20, y, 1100, y + 16), outline="black")
    gray = image.convert("L").rotate(2).resize((600, 800), Image.Resampling.LANCZOS)
    if gray.getextrema() != (0, 255) or sum(i * i for i in range(50000)) != 41665416675000:
        raise ValueError("Не прошла проверка вычислений")
    data = bytearray(8 << 20)
    data[-1] = 1
    if bytes(data)[-1] != 1:
        raise ValueError("Не прошла проверка памяти")
    return perf_counter() - start


def diagnose(root: Path) -> dict:
    """Рекомендует место обработки по запасу ресурсов без изменения настроек."""
    fallback = {
        "summary": "Характеристики определены частично",
        "recommended_location": "server",
        "recommended_model": _MODELS[0],
    }
    try:
        import psutil

        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        system, arch = platform.system(), platform.machine().lower()
        cpu, flags, gpu = _cpu(system)
        cores, threads = psutil.cpu_count(False), psutil.cpu_count()
        ram = psutil.virtual_memory()
        free = shutil.disk_usage(root).free
        elapsed = _sample()
        supported = (arch in ("x86_64", "amd64") and "avx2" in flags) or (
            arch in ("arm64", "aarch64") and bool({"neon", "asimd"}.intersection(flags))
        )
        usable = bool(
            cpu
            and cores
            and cores >= 4
            and threads
            and supported
            and elapsed <= 0.7
            and ram.total >= 11 * _GIB
            and ram.available >= 5 * _GIB
            and free >= 12 * _GIB
        )
        choice = _MODELS[1] if "8845HS" in cpu and ram.total >= 14 * _GIB and supported else _MODELS[0]
        if usable and cores >= 6 and ram.total >= 14 * _GIB and free >= 16 * _GIB and elapsed <= 0.4:
            if ram.available >= 7 * _GIB or "8845HS" in cpu:
                choice = _MODELS[1]
        if usable and cores >= 8 and ram.total >= 28 * _GIB and ram.available >= 13 * _GIB and free >= 22 * _GIB:
            choice = _MODELS[3]
        data = load(root)
        measurement = data.get("measurement")
        if measurement and measurement.get("model", data["model"]) in _MODELS:
            usable = (
                usable
                and measurement["stable"] is True
                and 0 < measurement["seconds"] <= 180
                and (0 < measurement["peak"] <= ram.available - 2 * _GIB)
            )
            if usable:
                choice = measurement.get("model", data["model"])
        commands = ", ".join(f for f in flags if f in {"sse2", "avx", "avx2", "neon", "asimd"})
        summary = (
            f"{system} {arch}, {cpu or 'CPU неизвестен'}, {cores or '?'} ядер / {threads or '?'} потоков, "
            f"{commands or 'инструкции неизвестны'}. "
            f"ОЗУ {ram.available / _GIB:.1f} из {ram.total / _GIB:.1f} ГиБ доступно, "
            f"диск {free / _GIB:.1f} ГиБ свободно, GPU {gpu or 'нет данных'}. Тест {elapsed * 1000:.0f} мс."
        )
        return dict(
            summary=summary,
            recommended_location="local" if usable else "server",
            recommended_model=choice,
            system=system,
            architecture=arch,
            cpu=cpu,
            flags=flags,
            cores=cores,
            threads=threads,
            ram_total=ram.total,
            ram_available=ram.available,
            disk_free=free,
            gpu=gpu,
            sample_seconds=elapsed,
        )
    except (
        ImportError,
        OSError,
        KeyError,
        TypeError,
        AttributeError,
        ValueError,
        RuntimeError,
        MemoryError,
        subprocess.SubprocessError,
    ):
        return fallback
