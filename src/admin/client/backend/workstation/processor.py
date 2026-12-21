"""Запускает изолированный процесс и контролирует дерево потомков."""

import os
import subprocess
from concurrent.futures import CancelledError
from contextlib import suppress
from pathlib import Path
from threading import Event
from time import monotonic

from ..platforms.workstation import child_process
from .concurrency import _RESERVATIONS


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
    with child_process(command, cwd, env, _RESERVATIONS.get()[-1:]) as child:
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
            for p in children.values():
                with suppress(psutil.NoSuchProcess):
                    p.kill()
            # До killpg нужно забрать статус лидера. На macOS группа из зомби даёт EPERM.
            child.wait()
            psutil.wait_procs(list(children.values()), timeout=3)
    return monotonic() - start, peak
