"""Проверяет квоты памяти и изоляцию дочернего обработчика."""

import os
from pathlib import Path
import subprocess
import sys

from src.admin.servers.rag.workers.documents.worker import _headroom


def test_memory_budget(tmp_path: Path) -> None:
    """Учитывает вытесняемый кэш, не выдавая tmpfs и память хоста за свободные страницы."""
    assert _headroom(tmp_path, 1000) == 1000
    (tmp_path / "memory.max").write_text("3584")
    (tmp_path / "memory.current").write_text("2100")
    stats = tmp_path / "memory.stat"
    stats.write_text("inactive_file 1200\nfile 1600\nshmem 200\n")
    assert _headroom(tmp_path, 4000) == 2684
    assert _headroom(tmp_path, 1800) == 1800
    stats.write_text("inactive_file 1200\nfile 1600\nshmem 800\n")
    assert _headroom(tmp_path, 4000) == 2284


def test_worker_environment() -> None:
    """В одноразовом процессе сохраняет пути llama и удаляет ключи до вызова парсеров."""
    subprocess.run(
        [
            sys.executable,
            "-c",
            "import os; from src.admin.document_processing.pipeline.offline import offline; offline(); "
            "assert os.environ['DOCUMENT_POI_HOME'] == 'fixture'; "
            "assert os.environ['FAA_LLAMA_MTMD'] == 'fixture-cli'; "
            "assert os.environ['LD_LIBRARY_PATH'] == 'fixture-lib'; "
            "assert not {'POSTGRES_PASSWORD', 'DATA_ENCRYPTION_KEY', 'REDIS_PASSWORD'}.intersection(os.environ)",
        ],
        env=dict(
            os.environ,
            DOCUMENT_POI_HOME="fixture",
            FAA_LLAMA_MTMD="fixture-cli",
            LD_LIBRARY_PATH="fixture-lib",
            POSTGRES_PASSWORD="sample",
            DATA_ENCRYPTION_KEY="sample",
            REDIS_PASSWORD="sample",
        ),
        check=True,
        timeout=15,
    )
