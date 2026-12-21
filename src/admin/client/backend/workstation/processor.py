"""Запускает изолированный процесс и контролирует дерево потомков."""

import os
import signal
import subprocess
import sys
from collections.abc import Iterator
from concurrent.futures import CancelledError
from contextlib import contextmanager, suppress
from pathlib import Path
from threading import Event, Lock
from time import monotonic

from .concurrency import _RESERVATIONS

_LAUNCH = Lock()


@contextmanager
def _windows_job() -> Iterator:
    """Завершает всё дерево вместе с sidecar, в том числе при его аварийном выходе."""
    import ctypes as c
    from ctypes import wintypes as w

    class Limits(c.Structure):
        """Описывает расширенные лимиты Windows Job Object."""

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
            """Привязывает приостановленный процесс к группе до запуска."""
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


def run(
    command: list[str], timeout: int, cwd: Path | None = None, *, cancelled: Event | None = None
) -> tuple[float, int]:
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
    if cancelled is not None and cancelled.is_set():
        raise CancelledError
    with _child(command, cwd, env) as child:
        try:
            process = psutil.Process(child.pid)
            while child.poll() is None:
                if cancelled is not None and cancelled.is_set():
                    raise CancelledError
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
            if cancelled is not None and cancelled.is_set():
                raise CancelledError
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
