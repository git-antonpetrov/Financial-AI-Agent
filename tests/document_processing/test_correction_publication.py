"""Проверяет серверную приёмку итогового текста страницы без словарных ограничений."""

from hashlib import sha256
from io import BytesIO
from uuid import uuid4

import pytest
from PIL import Image

from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.document_processing import Block, Document, Page, Result, Stage, write_artifact


def _validate(block: Block, *, status: str = "completed") -> Document:
    """Собирает артефакт и передаёт его серверной проверке публикации."""
    data = block.raw_text.encode()
    doc = Document(
        filename="test.txt", actual_format="txt", original_sha256=sha256(data).hexdigest(), document_id=str(uuid4())
    )
    result = Result(
        stages=(
            Stage(name="extraction", status="completed"),
            Stage(name="paddle", status="skipped"),
            Stage(name="deepseek", status="skipped"),
            Stage(name="qwen", status=status),
        )
    )
    output = BytesIO()
    write_artifact(output, BytesIO(data), doc, [block], result)
    output.seek(0)
    return DocumentStore.validate(doc, BytesIO(data), output, result)


def _block(raw: str, **changes) -> Block:
    """Создаёт блок с исходным текстом."""
    return Block(block_id="b", reading_order=0, source_address="line:1", raw_text=raw, **changes)


def test_qwen_text_is_accepted():
    """Принимает итоговый текст, даже если он не сводится к однобуквенной правке."""
    block = _block("двенадцать тысяч по договору", corrected_text="двенадцать тысяч по договору")
    assert _validate(block).filename == "test.txt"


def test_pending_stage_is_rejected():
    """Не публикует результат с незавершённой стадией каскада."""
    block = _block("документ", corrected_text="документ")
    try:
        _validate(block, status="pending")
    except ValueError:
        return
    raise AssertionError("pending должен быть отклонён")


def _png_bytes() -> bytes:
    """Создаёт учебный растр для проверки публикации изображения."""
    output = BytesIO()
    Image.new("RGB", (32, 16), "white").save(output, format="PNG")
    return output.getvalue()


def _validate_image(*, cascade: str | None) -> Document:
    """Передаёт PNG серверной проверке с заданным статусом стадий каскада."""
    data = _png_bytes()
    source = Document(
        document_id=str(uuid4()),
        filename="scan.png",
        actual_format="png",
        original_sha256=sha256(data).hexdigest(),
        pages=(Page(number=1, width=32, height=16, content_type="scanned", method="ocr", coverage=1),),
    )
    stages = [Stage(name="extraction", status="completed"), Stage(name="ocr", status="completed")]
    if cascade is not None:
        stages.extend(Stage(name=name, status=cascade) for name in ("paddle", "deepseek", "qwen"))
    result = Result(stages=tuple(stages))
    block = Block(
        block_id="line",
        reading_order=0,
        page_number=1,
        raw_text="Текст",
        corrected_text="Текст",
    )
    stream = BytesIO()
    write_artifact(stream, BytesIO(data), source, [block], result)
    stream.seek(0)
    return DocumentStore.validate(source, BytesIO(data), stream, result)


def test_png_skipped_cascade_is_rejected():
    """Не публикует PROCESSED PNG, если стадии каскада отмечены skipped."""
    with pytest.raises(ValueError, match="коррекция"):
        _validate_image(cascade="skipped")


def test_png_completed_cascade_is_accepted():
    """Принимает PNG после completed у paddle, deepseek и qwen."""
    assert _validate_image(cascade="completed").actual_format == "png"


def test_png_without_cascade_stages_stays_compatible():
    """Сохраняет приёмку старого PNG без стадий каскада."""
    assert _validate_image(cascade=None).filename == "scan.png"


def test_digital_pdf_skipped_cascade_is_accepted():
    """Принимает цифровой PDF, если каскад пропущен после успешной проверки."""
    import pymupdf

    with pymupdf.open() as pdf:
        pdf.new_page(width=240, height=120).insert_text((25, 50), "Договор")
        data = pdf.tobytes()
    source = Document(
        document_id=str(uuid4()),
        filename="act.pdf",
        actual_format="pdf",
        original_sha256=sha256(data).hexdigest(),
        pages=(Page(number=1, width=240, height=120, content_type="digital", method="native", coverage=1),),
    )
    result = Result(
        stages=(
            Stage(name="extraction", status="completed"),
            Stage(name="pdf_validation", status="completed"),
            Stage(name="paddle", status="skipped"),
            Stage(name="deepseek", status="skipped"),
            Stage(name="qwen", status="skipped"),
        )
    )
    block = Block(block_id="n", reading_order=0, page_number=1, source_address="page:1", raw_text="Договор")
    stream = BytesIO()
    write_artifact(stream, BytesIO(data), source, [block], result)
    stream.seek(0)
    assert DocumentStore.validate(source, BytesIO(data), stream, result).actual_format == "pdf"
