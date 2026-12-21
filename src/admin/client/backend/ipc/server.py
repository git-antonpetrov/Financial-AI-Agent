"""Привязывает сервер к loopback независимо от способа управления процессом."""

import signal
import socket
import sys
import threading

import uvicorn
from fastapi import FastAPI


class LocalServer(uvicorn.Server):
    """Закрывает длинные подписки до ожидания завершения запросов."""

    async def shutdown(self, sockets: list[socket.socket] | None = None) -> None:
        """Прекращает приём заданий и будит подписчиков."""
        self.config.app.state.monitor.close()
        self.config.app.state.jobs.stop()
        await super().shutdown(sockets=sockets)


def _watch_parent(server: uvicorn.Server) -> None:
    """Запрашивает штатный выход при закрытии родительского канала."""
    try:
        if sys.stdin is not None:
            sys.stdin.buffer.read(1)
    finally:
        server.should_exit = True


def serve(app: FastAPI, port: int, *, managed: bool) -> None:
    """Публикует фактический порт после успешной привязки и следит за владельцем."""
    host = "127.0.0.1"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        if sys.platform == "win32":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind((host, port))
        listener.listen()
        server = LocalServer(uvicorn.Config(app, host=host, port=port, access_log=False, proxy_headers=False))
        print(f"SIDECAR_PORT={listener.getsockname()[1]}", flush=True)
        if managed:
            threading.Thread(target=_watch_parent, args=(server,), daemon=True).start()
        # Uvicorn повторно посылает сигнал после штатной остановки и восстановления обработчиков.
        signals = [signal.SIGINT, signal.SIGTERM]
        if sys.platform == "win32":
            signals.append(signal.SIGBREAK)
        previous = {sig: signal.signal(sig, signal.SIG_IGN) for sig in signals}
        try:
            server.run(sockets=[listener])
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
