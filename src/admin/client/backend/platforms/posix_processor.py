"""Управляет группами обработчиков Linux и macOS при отмене и потере оболочки."""

import os
import signal
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from threading import Lock

_launch = Lock()
_groups: set[int] = set()
_closing = False


def _kill(pid: int) -> None:
    with suppress(ProcessLookupError):
        os.killpg(pid, signal.SIGKILL)


def shutdown() -> None:
    """Атомарно запрещает запуск новых обработчиков и останавливает текущие."""
    global _closing
    with _launch:
        _closing = True
        for pid in _groups:
            _kill(pid)


@contextmanager
def child_process(
    command: list[str], cwd: Path | None, env: dict[str, str], inherited: tuple[int, ...]
) -> Iterator[subprocess.Popen]:
    """Передаёт только дескриптор занятого места и изолирует группу от sidecar."""
    with _launch:
        if _closing:
            raise RuntimeError("Работа станции завершена")
        child = subprocess.Popen(
            command, cwd=cwd, env=env, start_new_session=True, pass_fds=inherited,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        _groups.add(child.pid)
    with child:
        try:
            yield child
        finally:
            with _launch:
                _groups.remove(child.pid)
                _kill(child.pid)
