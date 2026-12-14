"""Проверяет ограничения нативного моста между UDS и процессом Gramine."""

import asyncio
import os
from pathlib import Path
import socket
import stat
import sys

import pytest
import yaml

from src.agent_runtime.enclave import bridge


def test_compose_bounds_gramine() -> None:
    """Фиксирует закрытый контур и ограничения процесса с нестандартным профилем seccomp."""
    path = Path(__file__).resolve().parents[1] / "docker-compose.yml"
    runtime = yaml.safe_load(path.read_bytes())["services"]["agent-runtime"]
    assert runtime["platform"] == "linux/amd64"
    assert runtime["init"] is True and runtime["read_only"] is True
    assert runtime["security_opt"] == ["no-new-privileges:true", "seccomp=./src/agent_runtime/enclave/seccomp.json"]
    assert runtime["cap_drop"] == ["ALL"]
    assert runtime["user"] == "10001:10001"
    assert runtime["cpus"] == 2.0 and runtime["mem_limit"] == "2048m" and runtime["pids_limit"] == 100
    assert runtime["deploy"]["resources"]["limits"] == {"cpus": "2.0", "memory": "2048M", "pids": 100}
    assert not {"privileged", "ports", "cap_add", "network_mode", "command", "entrypoint"}.intersection(runtime)
    assert runtime["healthcheck"]["test"] == ["CMD", "python", "/app/src/agent_runtime/probe.py"]


@pytest.mark.skipif(sys.platform != "linux", reason="Проверка реальных UID и режимов Linux.")
def test_key_preflight(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет права ключей до запуска виртуальной файловой системы LibOS."""
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    keys = root / "jobs-key"
    keys.mkdir(mode=0o700)
    monkeypatch.setattr(bridge, "_KEYS", keys)
    monkeypatch.setattr(bridge, "_API", root / "runtime.sock")
    key = keys / "jobs.key"
    key.touch(mode=0o600)
    bridge._preflight()
    key.chmod(0o640)
    with pytest.raises(PermissionError):
        bridge._preflight()
    key.chmod(0o600)
    (keys / "privacy.key").symlink_to(key)
    with pytest.raises(PermissionError):
        bridge._preflight()


@pytest.mark.skipif(sys.platform != "linux", reason="Требуется SO_PEERCRED в Linux.")
def test_connector_socket_checks(tmp_path: Path) -> None:
    """Запрещает подмену сокета ссылкой, чужого владельца и доступ другим пользователям."""
    path = tmp_path / "tool.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(path))
        server.listen()
        path.chmod(0o666)
        with pytest.raises(PermissionError):
            asyncio.run(bridge._connector(path))
        path.chmod(0o600)
        link = tmp_path / "alias"
        link.symlink_to(path)
        with pytest.raises(PermissionError):
            asyncio.run(bridge._connector(link))

        async def connect() -> None:
            """Проверяет успешное открытие до изменения проверяемого владельца."""
            _, writer = await bridge._connector(path)
            writer.close()
            await writer.wait_closed()

        asyncio.run(connect())
        with pytest.MonkeyPatch.context() as patch:
            owner = os.geteuid()
            patch.setattr(os, "geteuid", lambda: owner + 1)
            with pytest.raises(PermissionError):
                bridge._private(path, stat.S_IFSOCK)
