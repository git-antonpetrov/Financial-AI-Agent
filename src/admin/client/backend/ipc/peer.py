"""Подтверждает оболочке Unix принадлежность TCP-соединения текущему процессу."""

import re
import sys
import time

import psutil


def _owns_connection(server: int, client: int) -> bool:
    """Ожидает accept и проверяет оба адреса и порта до отправки секрета."""
    process = psutil.Process()
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        if any(
            item.status == psutil.CONN_ESTABLISHED
            and item.laddr == ("127.0.0.1", server)
            and item.raddr == ("127.0.0.1", client)
            for item in process.net_connections(kind="tcp4")
        ):
            return True
        time.sleep(0.02)
    return False


def verify_connections(port: int) -> None:
    """Отвечает только на запросы из канала родителя до EOF или нарушения протокола."""
    if sys.stdin is None:
        return
    while line := sys.stdin.buffer.readline(64):
        match = re.fullmatch(rb"[0-9a-f]{32} ([0-9]{1,5})\n", line)
        if not match:
            return
        try:
            accepted = _owns_connection(port, int(match[1]))
        except (psutil.Error, OSError):
            accepted = False
        print("OK" if accepted else "DENIED", line.decode("ascii"), end="", flush=True)
