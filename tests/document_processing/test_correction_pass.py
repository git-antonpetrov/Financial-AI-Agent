"""Проверяет автономную коррекцию через публичную точку входа."""

from io import BytesIO
import os
from pathlib import Path
import subprocess
import sys

import pytest

from src.admin.document_processing import extract_file, read_artifact
from src.admin.document_processing.artifacts.presentation import present


def _run(path: Path):
    root = path.parent
    output = BytesIO()
    extract_file(path, output, correction_dir=root, checkpoint_dir=root / "check", document_id="fixed")
    output.seek(0)
    blocks = []
    with path.open("rb") as source:
        _, result, _ = read_artifact(output, source, blocks.append)
    return output.getvalue(), blocks, result


def test_checkpoint(tmp_path: Path):
    """Возобновляет завершённые стадии без SAGE, проверяет привязку к оригиналу."""
    path = tmp_path / "act.txt"
    path.write_text("лереработка  текста", encoding="utf8")
    data, blocks, report = _run(path)
    assert blocks[0].corrected_text == "переработка текста"
    assert blocks[0].raw_text.startswith("лереработка")
    assert blocks[0].corrections[0].accepted
    assert [s.name for s in report.stages if s.status == "skipped"] == ["sage", "qwen"]
    assert report.stages[-1].status == "completed"
    assert data == _run(path)[0]
    (saved,) = (tmp_path / "check").glob("verify-*.jsonl")
    if os.name == "posix":
        assert saved.stat().st_mode & 0o777 == 0o600
        assert saved.parent.stat().st_mode & 0o777 == 0o700
    saved.write_bytes(data[:-10])
    with pytest.raises(ValueError):
        _run(path)
    path.write_text("докумеит", encoding="utf8")
    _, changed, report = _run(path)
    assert changed[0].corrected_text == "докумеит"
    assert report.stages[-1].status == "pending"


def test_table(tmp_path: Path):
    """Сохраняет оригинал ячейки и исправляет представление без сдвига суммы."""
    path = tmp_path / "act.csv"
    path.write_text("Услуга,Цена\nлереработка,12500", encoding="utf8")
    _, blocks, _ = _run(path)
    assert blocks[0].table.cells[2].text == "лереработка"
    (view,) = present(BytesIO(blocks[0].model_dump_json().encode() + b"\n"))
    assert "переработка" in view.search and "Цена: 12500" in view.search


@pytest.mark.skipif(os.name != "posix", reason="Права POSIX")
def test_shared_checkpoint(tmp_path: Path):
    """Отклоняет чужую область хранения без изменения её прав."""
    from src.admin.document_processing.correction.runner import private_path

    folder = tmp_path / "shared"
    folder.mkdir()
    folder.chmod(0o755)
    with pytest.raises(PermissionError):
        private_path(folder, directory=True)
    assert folder.stat().st_mode & 0o777 == 0o755


def test_offline():
    """Проверяет запрет создания сетевых сокетов и разрешения адресов в отдельном процессе."""
    code = """
import os, socket
from src.admin.document_processing.pipeline.offline import offline
offline()
assert os.environ["HF_HUB_OFFLINE"] == "1"
for call in [socket.socket, lambda: socket.getaddrinfo("localhost", 80)]:
    try:
        call()
    except PermissionError:
        continue
    raise AssertionError("Network enabled")
"""
    subprocess.run([sys.executable, "-c", code], check=True, timeout=30)
