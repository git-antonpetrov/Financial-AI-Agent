"""Диагностика и локальные ресурсы общей рабочей станции администратора."""

from collections.abc import Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar
import json
import math
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
from tempfile import gettempdir
from tempfile import NamedTemporaryFile
from threading import Lock
from time import monotonic, perf_counter

_MODELS = ("qwen3-1.7b", "qwen3-4b", "qwen2.5-7b", "qwen3-8b")
_GIB = 1 << 30
_MAX_FILES = 32
_RESERVATIONS: ContextVar[tuple[int, ...]] = ContextVar("workstation_reservations", default=())
_LAUNCH = Lock()


def _defaults() -> dict:
    return {"configured": False, "location": "server", "model": _MODELS[0], "limit": 1, "benchmark": ""}


def _validate(location: str, model: str, limit: int) -> None:
    if (
        location not in ("local", "server")
        or model not in _MODELS
        or type(limit) is not int
        or not 1 <= limit <= _MAX_FILES
    ):
        raise ValueError("Недопустимые параметры обработки документов")


def load(root: Path) -> dict:
    """Читает атомарно опубликованный выбор или безопасные исходные значения."""
    try:
        data = json.loads((root / "workstation.json").read_text(encoding="utf-8"))
        _validate(data["location"], data["model"], data["limit"])
        if type(data["configured"]) is not bool or not isinstance(data["benchmark"], str):
            return _defaults()
        return {key: data[key] for key in (*_defaults(), "measurement") if key in data}
    except (FileNotFoundError, TypeError, KeyError, ValueError):
        return _defaults()


def _publish(root: Path, data: dict) -> None:
    file = NamedTemporaryFile(mode="w", dir=root, encoding="utf8", delete=False)
    path = Path(file.name)
    try:
        with file:
            json.dump(data, file, ensure_ascii=False, allow_nan=False)
            file.flush()
            os.fsync(file.fileno())
        path.replace(root / "workstation.json")
    finally:
        path.unlink(missing_ok=True)


@contextmanager
def _lock(root: Path, name: str, wait: bool = False) -> Iterator[int]:
    """Закрытие дескриптора освобождает блокировку и при аварии процесса."""
    with (root / name).open("a+b") as stream:
        if os.name == "nt":
            import msvcrt

            stream.seek(0)
            try:
                msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK if wait else msvcrt.LK_NBLCK, 1)
            except PermissionError as exc:
                raise BlockingIOError("Ресурс занят") from exc
        else:
            import fcntl

            fcntl.flock(stream, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        yield stream.fileno()


def save(root: Path, location: str, model: str, limit: int, benchmark: str | None = None) -> None:
    """Сохраняет выбор независимо от рекомендации и наличия весов."""
    _validate(location, model, limit)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _lock(root, "admission.lock", wait=True):
        data = load(root)
        measured = data.get("measurement", {})
        if not isinstance(measured, dict) or measured.get("model", data["model"]) != model or benchmark is not None:
            data.pop("measurement", None)
            data["benchmark"] = benchmark or ""
        data.update(configured=True, location=location, model=model, limit=limit)
        _publish(root, data)


def save_benchmark(root: Path, model: str, seconds: float, peak: int, stable: bool) -> None:
    """Запоминает фактический прогон, не меняя выбор и лимит администратора."""
    _validate("local", model, 1)
    if not math.isfinite(seconds) or seconds < 0 or type(peak) is not int or peak < 0 or type(stable) is not bool:
        raise ValueError("Некорректный результат теста")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _lock(root, "admission.lock", wait=True):
        data = load(root)
        data["measurement"] = {"model": model, "peak": peak, "seconds": seconds, "stable": stable}
        status = "успешно" if stable else "ошибка"
        data["benchmark"] = f"{model} — {status}, {seconds:.1f} с, пик ОЗУ {peak / _GIB:.2f} ГиБ"
        _publish(root, data)


@contextmanager
def slot(root: Path) -> Iterator[None]:
    """Считает и старшие занятые места после уменьшения общего лимита."""
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _lock(root, "admission.lock", wait=True):
        limit = load(root)["limit"]
        occupied = 0
        free = None
        for i in range(_MAX_FILES):
            name = f"document-{i}.lock"
            if free and not (root / name).exists():
                continue
            try:
                with _lock(root, name):
                    free = free or name
            except BlockingIOError:
                occupied += 1
                if occupied >= limit:
                    raise BlockingIOError("Лимит одновременной обработки исчерпан") from None
        if free is None:
            raise BlockingIOError("Все места заняты")
        reservation = _lock(root, free)
        descriptor = reservation.__enter__()
        _RESERVATIONS.set((*_RESERVATIONS.get(), descriptor))
    try:
        yield
    finally:
        _RESERVATIONS.set(tuple(fd for fd in _RESERVATIONS.get() if fd != descriptor))
        reservation.__exit__(None, None, None)


def _cpu(system: str) -> tuple[str, list[str], str]:
    """Читает модель и набор команд без идентификаторов устройств."""
    if system == "Windows":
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
    if system == "Darwin":

        def sysctl(key: str) -> str:
            return subprocess.check_output(["/usr/sbin/sysctl", "-n", key], timeout=2, text=True).strip()

        cpu = sysctl("machdep.cpu.brand_string")
        flags = (
            ["neon"]
            if platform.machine() == "arm64" and sysctl("hw.optional.neon") == "1"
            else sysctl("machdep.cpu.leaf7_features").lower().split()
        )
        return cpu, flags, "Apple Silicon" if cpu.startswith("Apple M") else ""
    if system == "Linux":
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


@contextmanager
def _windows_job() -> Iterator:
    """Завершает всё дерево вместе с sidecar, в том числе при его аварийном выходе."""
    import ctypes as c
    from ctypes import wintypes as w

    class Limits(c.Structure):
        _fields_ = [
            ("per_process", c.c_int64),
            ("per_job", c.c_int64),
            ("flags", w.DWORD),
            ("minimum", c.c_size_t),
            ("maximum", c.c_size_t),
            ("count", w.DWORD),
            ("affinity", c.c_size_t),
            ("priority", w.DWORD),
            ("schedule", w.DWORD),
            ("counters", c.c_uint64 * 6),
            ("memory", c.c_size_t * 4),
        ]

    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.restype = w.HANDLE
    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise c.WinError(c.get_last_error())
    handle = w.HANDLE(job)
    try:
        limits = Limits(flags=0x2000)  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel.SetInformationJobObject(handle, 9, c.byref(limits), c.sizeof(limits)):
            raise c.WinError(c.get_last_error())

        def assign(child: subprocess.Popen) -> None:
            import psutil

            if not kernel.AssignProcessToJobObject(handle, w.HANDLE(int(child._handle))):
                raise c.WinError(c.get_last_error())
            psutil.Process(child.pid).resume()

        yield assign
    finally:
        kernel.CloseHandle(handle)


@contextmanager
def _child(command: list[str], cwd: Path | None, env: dict[str, str]) -> Iterator[subprocess.Popen]:
    """Запускает изолированный обработчик с локальной средой пакета."""
    options = dict(cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if os.name != "nt":
        inherited = _RESERVATIONS.get()[-1:]
        with subprocess.Popen(command, start_new_session=True, pass_fds=inherited, **options) as child:
            yield child
        return
    import ctypes

    with _windows_job() as assign:
        # Упакованный sidecar наследует путь загрузчика DLL PyInstaller.
        with _LAUNCH:
            bundle = getattr(sys, "_MEIPASS", None)
            if bundle and not ctypes.windll.kernel32.SetDllDirectoryW(None):
                raise ctypes.WinError()
            try:
                # CREATE_SUSPENDED исключает рождение потомков до привязки к Job.
                child = subprocess.Popen(command, creationflags=subprocess.CREATE_NO_WINDOW | 4, **options)
            finally:
                if bundle:
                    ctypes.windll.kernel32.SetDllDirectoryW(bundle)
        with child:
            try:
                assign(child)
                yield child
            finally:
                if child.poll() is None:
                    child.kill()


def run(command: list[str], timeout: int, cwd: Path | None = None) -> tuple[float, int]:
    """Ожидает локальный обработчик и измеряет суммарный RSS дерева процессов."""
    import psutil

    if timeout <= 0 or not command or not Path(command[0]).is_absolute():
        raise ValueError("Нужен абсолютный путь к обработчику и положительный таймаут")
    allowed = {
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "LANG",
        "LC_ALL",
        "SYSTEMDRIVE",
        "PROGRAMDATA",
        "PROGRAMFILES",
    }
    env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
    env.update(PYINSTALLER_RESET_ENVIRONMENT="1", PYTHONNOUSERSITE="1", OMP_NUM_THREADS="1")
    start = monotonic()
    peak = 0
    children = {}
    with _child(command, cwd, env) as child:
        try:
            process = psutil.Process(child.pid)
            while child.poll() is None:
                if monotonic() - start >= timeout:
                    raise TimeoutError("Истекло время локальной обработки")
                with suppress(psutil.NoSuchProcess):
                    descendants = process.children(recursive=True)
                    children.update((p.pid, p) for p in descendants)
                    rss = process.memory_info().rss
                    for p in descendants:
                        with suppress(psutil.NoSuchProcess):
                            rss += p.memory_info().rss
                    peak = max(peak, rss)
                with suppress(subprocess.TimeoutExpired):
                    child.wait(timeout=0.1)
            if child.returncode:
                raise RuntimeError("Ошибка локальной обработки")
        finally:
            if child.poll() is None:
                with suppress(psutil.NoSuchProcess):
                    parent = psutil.Process(child.pid)
                    parent.suspend()
                    children.update((p.pid, p) for p in parent.children(recursive=True))
                child.kill()
            if os.name != "nt":
                with suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
            for p in children.values():
                with suppress(psutil.NoSuchProcess):
                    p.kill()
            psutil.wait_procs(list(children.values()), timeout=3)
    return monotonic() - start, peak
