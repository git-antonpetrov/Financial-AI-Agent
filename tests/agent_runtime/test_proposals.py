"""Проверяет, что старый SAGE-проход предложений больше не участвует в обработке."""

from io import BytesIO
from pathlib import Path

import pytest

from src.admin.document_processing import extract_file, read_artifact


def test_legacy_proposals_module_is_removed() -> None:
    """Не оставляет модуль точечных SAGE-предложений в пакете обработки."""
    with pytest.raises(ModuleNotFoundError):
        __import__("src.admin.document_processing.correction.proposals")


def test_txt_keeps_digital_text_without_sage_patches(tmp_path: Path) -> None:
    """Сохраняет цифровое извлечение TXT без словарных правок SAGE."""
    path = tmp_path / "act.txt"
    text = "Банк получил докумеит. Сумма платежа не превышает 12500 рублей."
    path.write_text(text, encoding="utf-8")
    models = tmp_path / "models"
    models.mkdir()
    output = BytesIO()
    extract_file(path, output, correction_dir=models, document_id="fixed")
    output.seek(0)
    blocks = []
    with path.open("rb") as original:
        _, result, _ = read_artifact(output, original, blocks.append)
    (block,) = blocks
    statuses = {stage.name: stage.status for stage in result.stages}
    assert block.raw_text == text
    assert block.corrected_text == text
    assert statuses["extraction"] == "completed"
    assert statuses["paddle"] == "skipped"
    assert statuses["deepseek"] == "skipped"
    assert statuses["qwen"] == "skipped"
    assert "sage" not in statuses
    assert "verify" not in statuses
