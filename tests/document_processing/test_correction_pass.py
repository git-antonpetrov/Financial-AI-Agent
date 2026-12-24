"""Проверяет контрольные точки каскада и запрет сети."""

import os
from pathlib import Path

import pytest

from src.admin.document_processing.correction.runner import private_path


@pytest.mark.skipif(os.name != "posix", reason="Права POSIX")
def test_shared_checkpoint(tmp_path: Path):
    """Отклоняет чужую область хранения без изменения её прав."""
    folder = tmp_path / "shared"
    folder.mkdir()
    folder.chmod(0o755)
    with pytest.raises(PermissionError):
        private_path(folder, directory=True)
    assert folder.stat().st_mode & 0o777 == 0o755


def test_offline():
    """Сохраняет пути llama, удаляет секреты и запрещает сеть после изоляции."""
    code = """
import os, socket
from src.admin.document_processing.pipeline.offline import offline
offline()
assert os.environ["HF_HUB_OFFLINE"] == "1"
assert os.environ["FAA_LLAMA_MTMD"] == "fixture-cli"
assert os.environ["LD_LIBRARY_PATH"] == "fixture-lib"
assert os.environ["PATH"]
assert "POSTGRES_PASSWORD" not in os.environ
assert "DATA_ENCRYPTION_KEY" not in os.environ
for call in [socket.socket, lambda: socket.getaddrinfo("localhost", 80)]:
    try:
        call()
    except OSError:
        continue
    raise SystemExit("сеть доступна")
"""
    import subprocess
    import sys

    subprocess.run(
        [sys.executable, "-c", code],
        env=dict(
            os.environ,
            FAA_LLAMA_MTMD="fixture-cli",
            LD_LIBRARY_PATH="fixture-lib",
            POSTGRES_PASSWORD="sample",
            DATA_ENCRYPTION_KEY="sample",
        ),
        check=True,
    )
