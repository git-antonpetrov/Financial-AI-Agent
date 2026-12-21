"""Проверяет подтверждение TCP-соединений в анонимном канале родителя."""

import io
import os
import socket
import subprocess
import sys

import pytest

from src.admin.client.backend.ipc import peer


def test_verify_connections(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Разрешает только подключение к подтверждённому серверному порту."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        with socket.create_connection(listener.getsockname()) as client, listener.accept()[0] as server:
            local = client.getsockname()[1]
            request = f"{'a' * 32} {local}\n"
            rejected = f"{'b' * 32} 0\n"
            lines = (request + rejected + "invalid\n" + request).encode()
            monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(lines)))
            peer.verify_connections(server.getsockname()[1])
            assert capsys.readouterr().out == f"OK {request}DENIED {rejected}"


def test_peer_access_error(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Запрещает соединение при недоступности информации ОС."""
    def denied(*args: object, **kwargs: object) -> None:
        """Имитирует ограничение доступа процесса к таблице соединений."""
        raise PermissionError

    monkeypatch.setattr(peer.psutil.Process, "net_connections", denied)
    request = f"{'c' * 32} 12345\n"
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(request.encode())))
    peer.verify_connections(55000)
    assert capsys.readouterr().out == f"DENIED {request}"


@pytest.mark.skipif(os.name != "posix", reason="Использует отдельную Unix-сессию")
def test_eof_stops_processor_group() -> None:
    """Проверяет потерю оболочки при работающем обработчике и его дочернем процессе."""
    script = """
import os
from pathlib import Path
from types import SimpleNamespace

from src.admin.client.backend.ipc.server import _watch_parent
from src.admin.client.backend.platforms.posix_processor import child_process

server = SimpleNamespace(should_exit=False)
with child_process(["/bin/sh", "-c", "sleep 60 & wait"], Path.cwd(), dict(os.environ), ()) as child:
    import psutil
    import time
    for _ in range(100):
        children = psutil.Process(child.pid).children()
        if children:
            break
        time.sleep(0.01)
    assert children
    _watch_parent(server, 0)
    assert server.should_exit
    assert child.wait(timeout=2) < 0
    for _ in range(100):
        if not children[0].is_running() or children[0].status() == psutil.STATUS_ZOMBIE:
            break
        time.sleep(0.01)
    else:
        raise AssertionError("Остался дочерний процесс")
"""
    subprocess.run([sys.executable, "-c", script], input=b"", start_new_session=True, check=True, timeout=15)
