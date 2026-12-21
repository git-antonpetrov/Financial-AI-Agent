"""Привязывает сервер к loopback и передаёт WPF номер занятого порта."""

import socket
import sys
import threading

import uvicorn
from fastapi import FastAPI


def _watch_parent(server: uvicorn.Server) -> None:
    """Запрашивает штатный выход при закрытии канала родителя."""
    if sys.stdin is not None:
        try:
            sys.stdin.buffer.read(1)
        finally:
            server.should_exit = True


def serve(app: FastAPI, port: int) -> None:
    """Публикует порт только после успешной привязки сокета."""
    host = "127.0.0.1"
    if port:
        uvicorn.run(app, host=host, port=port)
        return
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        if sys.platform == "win32":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind((host, 0))
        listener.listen()
        print(f"SIDECAR_PORT={listener.getsockname()[1]}", flush=True)
        server = uvicorn.Server(uvicorn.Config(app, host=host, port=0))
        threading.Thread(target=_watch_parent, args=(server,), daemon=True).start()
        server.run(sockets=[listener])
