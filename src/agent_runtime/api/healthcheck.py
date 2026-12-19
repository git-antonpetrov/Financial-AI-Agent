"""Проверяет живой HTTP-процесс по Unix-сокету, не импортируя агентные графы."""

import hashlib
from http.client import HTTPResponse
import json
import os
from pathlib import Path
import re
import socket
import tomllib

_MANIFEST = Path("/app/runtime.manifest")
_START_HASH = Path("/tmp/runtime.manifest.sha256")
_CHANNELS = {
    "postgres-db:5432", "admin-server.internal:443", "oauth2.googleapis.com:443", "{vertex}:443",
    "127.0.0.1:17000", "127.0.0.1:17001", "127.0.0.1:17002", "127.0.0.1:17003",
}


def _manifest_report() -> dict:
    """Извлекает объявленные каналы из тех же байтов, для которых проверена контрольная сумма."""
    content = _MANIFEST.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    if _START_HASH.read_text(encoding="ascii") != digest:
        return {"verified": False}
    # Не разбираем многомегабайтный список trusted_files на каждом опросе.
    header = content.partition(b"\nsgx.trusted_files = [")[0]
    env = tomllib.loads(header.decode("utf-8"))["loader"]["env"]
    channels = env["AGENT_RUNTIME_CHANNELS"].split()
    if not channels or not set(channels) <= _CHANNELS:
        raise ValueError("Неизвестный канал манифеста")
    location = os.environ.get("VERTEX_LOCATION", "global")
    if not re.fullmatch("[a-z0-9][a-z0-9-]{0,31}", location):
        raise ValueError("Некорректный регион Vertex")
    host = ("" if location == "global" else location + "-") + "aiplatform.googleapis.com"
    return {"verified": True, "sha256": digest, "connections": [c.replace("{vertex}", host) for c in channels]}


def main() -> int:
    """Сверяет доступность очереди и режим допуска с конфигурацией контейнера."""
    try:
        report = _manifest_report()
    except (OSError, KeyError, ValueError, AttributeError):
        return 1
    if not report["verified"]:
        print(json.dumps(report))
        return 1
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(3)
        connection.connect(os.environ["AGENT_RUNTIME_SOCKET"])
        connection.sendall(b"GET /health HTTP/1.1\r\nHost: runtime\r\nConnection: close\r\n\r\n")
        with HTTPResponse(connection) as response:
            response.begin()
            expected = {"status": "ok", "authorized_api": bool(os.environ.get("AGENT_RUNTIME_ISSUER_KEY"))}
            if response.status != 200 or json.load(response) != expected:
                return 1
            print(json.dumps(report))
            return 0


if __name__ == "__main__":
    raise SystemExit(main())
