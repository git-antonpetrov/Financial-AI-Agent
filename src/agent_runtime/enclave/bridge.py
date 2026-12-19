"""Запускает Gramine и передаёт байты между закрытыми UDS и loopback контейнера."""

from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack, suppress
from functools import partial
import hashlib
import os
from pathlib import Path
import signal
import socket
import stat
import struct
import sys

# Изолированный интерпретатор (-I) загружает общий контракт только из образа.
if __name__ == "__main__":
    sys.path.insert(0, "/app")

from src.agent_runtime.shared.transport import API_PORT, CONNECTOR_PORTS, HOST

_API = Path("/app/run/runtime.sock")
_KEYS = Path("/app/jobs-key")
_CONNECTORS = Path("/app/connectors")
_GRAMINE = "/usr/bin/gramine-direct"
_LIMIT = 64


def _private(path: Path, kind: int) -> None:
    """Сверяет тип, владельца и права по метаданным Linux до перехода в LibOS."""
    info = path.lstat()
    if stat.S_IFMT(info.st_mode) != kind or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError("Владелец, права или тип объекта не соответствуют приватному тому.")


def _preflight() -> None:
    """Отказывает при небезопасном монтировании каталогов, ключей или исходной БД."""
    _private(_API.parent, stat.S_IFDIR)
    _private(_KEYS, stat.S_IFDIR)
    for path in _KEYS.iterdir():
        _private(path, stat.S_IFREG)
    for suffix in ("", "-wal", "-journal"):
        path = Path("/legacy-state/agent_runtime.db" + suffix)
        with suppress(FileNotFoundError):
            if not stat.S_ISREG(path.lstat().st_mode):
                raise PermissionError("Для импорта требуется обычный файл.")


async def _copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Передаёт ограниченные блоки с обратным давлением и поддержкой одностороннего EOF."""
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    writer.write_eof()


async def _connector(path: Path) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Проверяет разрешения сокета и UID процесса коннектора до отправки данных."""
    _private(path, stat.S_IFSOCK)
    reader, writer = await asyncio.open_unix_connection(path)
    try:
        credentials = writer.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        if struct.unpack("iII", credentials)[1] != os.geteuid():
            raise PermissionError("Неверный владелец соединения.")
    except BaseException:
        writer.close()
        raise
    return reader, writer


class Relay:
    """Ограничивает число одновременных передач на фиксированном маршруте."""

    def __init__(self, path: Path | None) -> None:
        self._path = path
        self._active = 0

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Закрывает обе стороны при ошибке или превышении общего срока запроса."""
        if self._active >= _LIMIT:
            writer.close()
            return
        self._active += 1
        try:
            async with asyncio.timeout(30):
                if self._path is None:
                    incoming, outgoing = await asyncio.open_connection(HOST, API_PORT)
                else:
                    incoming, outgoing = await _connector(self._path)
                try:
                    async with asyncio.TaskGroup() as group:
                        request = group.create_task(_copy(reader, outgoing))
                        await _copy(incoming, writer)
                        request.cancel()
                finally:
                    outgoing.close()
        except* OSError:
            # Отключённый коннектор и разрыв соединения закрывают только этот поток.
            pass
        finally:
            self._active -= 1
            writer.close()


async def _run() -> int:
    """Удерживает внешние сокеты в течение жизни Gramine и передаёт ему остановку."""
    async with AsyncExitStack() as stack:
        for kind, port in CONNECTOR_PORTS.items():
            relay = Relay(_CONNECTORS / kind / "connector.sock")
            await stack.enter_async_context(await asyncio.start_server(relay.handle, HOST, port))
        public = Relay(None)
        await stack.enter_async_context(await asyncio.start_unix_server(public.handle, _API))
        _API.chmod(0o600)
        # /tmp моста находится вне частной tmpfs LibOS. Корневой слой образа доступен только для чтения.
        with Path("/app/runtime.manifest").open("rb") as manifest:
            digest = hashlib.file_digest(manifest, "sha256").hexdigest()
        Path("/tmp/runtime.manifest.sha256").write_text(digest, encoding="ascii")
        process = await asyncio.create_subprocess_exec(_GRAMINE, "runtime", cwd="/app")
        loop = asyncio.get_running_loop()
        for signum in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(signum, partial(process.send_signal, signum))
        result = await process.wait()
        return result if result >= 0 else 128 - result


def main() -> int:
    """Захватывает блокировку до очистки оставшегося сокета и запускает единственное ядро."""
    import fcntl

    os.umask(0o077)
    _preflight()
    descriptor = os.open(_API.with_suffix(".lock"), os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with suppress(FileNotFoundError):
            _private(_API, stat.S_IFSOCK)
            _API.unlink()
        try:
            return asyncio.run(_run())
        finally:
            if _API.is_socket():
                _API.unlink()


if __name__ == "__main__":
    raise SystemExit(main())
