"""Проверяет живой HTTP-процесс по Unix-сокету, не импортируя агентные графы."""

from http.client import HTTPResponse
import json
import os
import socket


def main() -> int:
    """Сверяет доступность очереди и режим допуска с конфигурацией контейнера."""
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(3)
        connection.connect(os.environ["AGENT_RUNTIME_SOCKET"])
        connection.sendall(b"GET /health HTTP/1.1\r\nHost: runtime\r\nConnection: close\r\n\r\n")
        with HTTPResponse(connection) as response:
            response.begin()
            expected = {"status": "ok", "authorized_api": bool(os.environ.get("AGENT_RUNTIME_ISSUER_KEY"))}
            return 0 if response.status == 200 and json.load(response) == expected else 1


if __name__ == "__main__":
    raise SystemExit(main())
