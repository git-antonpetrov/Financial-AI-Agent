"""Задаёт фиксированные адреса связи ядра с локальным мостом Unix-сокетов."""

import os

HOST = "127.0.0.1"
API_PORT = 17000
CONNECTOR_PORTS = {"api": 17001, "mcp": 17002, "browser": 17003}


def uses_loopback() -> bool:
    """Выбирает транспорт по конфигурации процесса и отклоняет неизвестный режим."""
    transport = os.getenv("AGENT_RUNTIME_TRANSPORT", "uds")
    if transport not in {"uds", "loopback"}:
        raise ValueError("AGENT_RUNTIME_TRANSPORT принимает только uds или loopback.")
    return transport == "loopback"
