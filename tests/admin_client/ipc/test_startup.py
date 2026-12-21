"""Проверяет запуск и упаковку локального сервиса."""

import os
import runpy
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from tests.helpers.crypto_material import create_test_ca_and_client_cert

backend_path = Path(__file__).resolve().parents[3] / "src/admin/client/backend"
IPC_SECRET = "unit-ipc-secret"


@pytest.fixture
def subprocess_certificates(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Дочерний интерпретатор не наследует подмену Win32, поэтому использует учебные файлы."""
    ca, client, _ = create_test_ca_and_client_cert()
    for variable, filename, pem in (
        ("CA_CERT_PATH", "ca.crt", ca),
        ("ADMIN_CLIENT_CERT_PATH", "admin_client.crt", client),
    ):
        path = tmp_path / filename
        path.write_text(pem, encoding="ascii")
        monkeypatch.setenv(variable, str(path))


@pytest.mark.usefixtures("subprocess_certificates")
def test_admin_client_ports_dynamic_configuration():
    """Проверяет, что родитель получает выбранный ОС порт уже занятого loopback-сокета."""
    script = """
import runpy
import sys
import uvicorn

def start(self, sockets):
    host, port = sockets[0].getsockname()
    assert host == "127.0.0.1"
    assert port > 0
    print(f"BOUND={port}")

uvicorn.Server.run = start
sys.argv = ["main.py", "--port", "0"]
runpy.run_path("main.py", run_name="__main__")
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=backend_path,
        input="",
        env={**os.environ, "SIDECAR_IPC_SECRET": IPC_SECRET},
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    announcement, actual = result.stdout.splitlines()[-2:]
    assert announcement.startswith("SIDECAR_PORT=")
    assert announcement.removeprefix("SIDECAR_PORT=") == actual.removeprefix("BOUND=")


@pytest.mark.parametrize("with_processor", [False, True])
def test_packaging_contract(monkeypatch: pytest.MonkeyPatch, with_processor: bool) -> None:
    """Проверяет настройки упаковки и включение индекса только в комплект с обработчиком."""
    spec = backend_path.parent / "scripts/backend/admin-backend.spec"
    analysis, exe, collect = MagicMock(), MagicMock(), MagicMock()
    monkeypatch.setattr(sys, "argv", [str(spec), *(["--with-processor"] if with_processor else [])])
    runpy.run_path(
        str(spec),
        init_globals={
            "SPECPATH": str(spec.parent), "Analysis": analysis, "PYZ": MagicMock(), "EXE": exe, "COLLECT": collect,
        },
    )
    options = analysis.call_args.kwargs
    assert analysis.call_args.args[0] == [str(backend_path / "main.py")]
    assert options["pathex"] == [str(Path(__file__).resolve().parents[3])]
    assert options["datas"] == ([(str(backend_path / "dist/processor.json"), ".")] if with_processor else [])
    if sys.platform == "win32":
        assert exe.call_args.kwargs["icon"] == str(backend_path.parent / "frontend/desktop/Resources/Icons/icon.ico")
        assert exe.call_args.kwargs["version"] == str(spec.parent / "windows-version.txt")
        collect.assert_not_called()
    else:
        assert exe.call_args.kwargs["exclude_binaries"]
        assert collect.call_args.kwargs["name"] == "backend"
    assert options["optimize"] == 2
    assert {"pdb", "unittest", "tkinter"} <= set(options["excludes"])
    assert exe.call_args.kwargs["disable_windowed_traceback"] is True


@pytest.mark.parametrize("with_secret", [False, True])
@pytest.mark.usefixtures("subprocess_certificates")
def test_frozen_startup_without_console(with_secret: bool) -> None:
    """Запускает точку входа без консоли и проверяет IPC gate и логирование Uvicorn."""
    script = """
import runpy
import sys
import traceback

import uvicorn

diagnostics = sys.stderr
sys.frozen = True
sys.stdout = sys.stderr = None

def start(self, sockets):
    host, port = sockets[0].getsockname()
    assert host == "127.0.0.1"
    assert port == 8123
    assert not self.config.access_log
    raise SystemExit(23)

uvicorn.Server.run = start
sys.argv = ["main.py", "--port", "8123"]
try:
    runpy.run_path("main.py", run_name="__main__")
except Exception:
    traceback.print_exc(file=diagnostics)
    raise SystemExit(2)
"""
    environment = {**os.environ, "SIDECAR_IPC_SECRET": IPC_SECRET if with_secret else ""}
    process = subprocess.run(
        [sys.executable, "-c", script],
        cwd=backend_path,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert process.returncode == (23 if with_secret else 1), process.stderr
