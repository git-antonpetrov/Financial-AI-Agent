"""Управляет группой обработчика Windows и путём поиска DLL."""

import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Lock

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
def child_process(
    command: list[str], cwd: Path | None, env: dict[str, str], inherited: tuple[int, ...]
) -> Iterator[subprocess.Popen]:
    """Запускает изолированный обработчик с локальной средой пакета."""
    options = dict(cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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
