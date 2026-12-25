"""Проверяет, что успешного статуса клиента недостаточно для публикации неполного PDF."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
from uuid import uuid4

import pymupdf
import pytest

from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.document_processing import Block, Document, Page, Result, Stage, extract_file, read_artifact, write_artifact
from src.admin.document_processing.contracts import BoundingBox, Preparation, Reading, Retry
from src.admin.document_processing.contracts.upload import Manifest


def _original(*, blank: bool = False) -> bytes:
    """Создаёт две физические страницы с управляемой пустотой второй."""
    with pymupdf.open() as pdf:
        pdf.new_page(width=240, height=120).insert_text((25, 50), "First")
        second = pdf.new_page(width=240, height=120)
        if not blank:
            second.insert_text((25, 50), "Last")
        return pdf.tobytes()


def _validate(data: bytes, *, last: str = "digital", version: bool = True, omit: bool = False) -> Document:
    """Пересчитывает хеши и контрольную точку даже для логически неполного результата."""
    first = Page(number=1, width=240, height=120, content_type="digital", method="native", coverage=1)
    pages = [first]
    blocks = [Block(block_id="first", reading_order=0, raw_text="First", page_number=1)]
    if last != "absent":
        second = first.model_copy(update={"number": 2})
        if last == "blank":
            second = second.model_copy(update={"content_type": "blank", "method": "none"})
        elif last == "resized":
            second = second.model_copy(update={"height": 245})
        elif last in {"ocr", "mixed"}:
            second = second.model_copy(update={"method": last, "coverage": 0.01})
        if last != "blank" and not omit:
            blocks.append(Block(block_id="last", reading_order=1, raw_text="Last", page_number=2))
        pages.append(second)
    source = Document(
        document_id=str(uuid4()), filename="act.pdf", actual_format="pdf", original_sha256=sha256(data).hexdigest()
    )
    doc = source.model_copy(update={"pages": tuple(pages)})
    stages = [Stage(name="extraction", status="completed")]
    if version:
        warnings = (last,) if last in {"pdf_incomplete", "ocr_required", "ocr_failed"} else ()
        stages.append(Stage(name="pdf_validation", status="completed", warnings=warnings))
    if last in {"ocr", "mixed"}:
        stages.append(Stage(name="ocr", status="completed"))
    result = Result(stages=tuple(stages))
    stream = BytesIO()
    write_artifact(stream, BytesIO(data), doc, blocks, result)
    stream.seek(0)
    return DocumentStore.validate(source, BytesIO(data), stream, result)


@pytest.mark.parametrize("last", ["absent", "blank", "resized"])
def test_false_success(last: str) -> None:
    """Не доверяет корректно сериализованному, но ложному отчёту клиента."""
    with pytest.raises(ValueError, match="Реестр страниц"):
        _validate(_original(), last=last)


def test_incomplete() -> None:
    """Отклоняет пустую запись цифровой страницы, обрыв оригинала и пропуск аналитики."""
    with pytest.raises(ValueError, match="необработанные"):
        _validate(_original(), omit=True)
    with pytest.raises(ValueError, match="оборван"):
        _validate(_original().split(b"%%EOF")[0])
    with pytest.raises(ValueError, match="Полнота"):
        _validate(_original(), version=False)


@pytest.mark.parametrize("last", ["ocr_required", "ocr_failed", "pdf_incomplete"])
def test_inconsistent_report(last: str) -> None:
    """Успешный статус не отменяет критическое предупреждение незавершённого первого прохода."""
    with pytest.raises(ValueError, match="Полнота|Неполная|Не подтверждена полнота OCR"):
        _validate(_original(), last=last)


def test_diagnostic_warnings_do_not_block_digital_pdf() -> None:
    """Принимает цифровой PDF без каскада при диагностических кодах синтаксиса и восстановления."""
    data = _original()
    pages = (
        Page(number=1, width=240, height=120, content_type="digital", method="native", coverage=1),
        Page(number=2, width=240, height=120, content_type="digital", method="native", coverage=1),
    )
    blocks = [
        Block(block_id="first", reading_order=0, raw_text="First", page_number=1),
        Block(block_id="last", reading_order=1, raw_text="Last", page_number=2),
    ]
    source = Document(
        document_id=str(uuid4()), filename="act.pdf", actual_format="pdf", original_sha256=sha256(data).hexdigest()
    )
    document = source.model_copy(
        update={
            "pages": pages,
            "warnings": ("pdf_syntax", "pdf_page_count_unverified", "pdf_repaired", "qpdf_repaired"),
        }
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
    stream = BytesIO()
    write_artifact(stream, BytesIO(data), document, blocks, result)
    stream.seek(0)
    accepted = DocumentStore.validate(source, BytesIO(data), stream, result)
    assert accepted.warnings == document.warnings
    assert [page.method for page in accepted.pages] == ["native", "native"]


def test_cascade_accepts_first_pass_pdf_incomplete() -> None:
    """Принимает готовый каскадный JSONL, даже если первый проход оставил pdf_incomplete."""
    data = _original()
    pages = (
        Page(number=1, width=240, height=120, content_type="scanned", method="ocr", coverage=1),
        Page(number=2, width=240, height=120, content_type="broken_text_layer", method="mixed", coverage=1),
    )
    blocks = [
        Block(block_id="first", reading_order=0, raw_text="First", page_number=1),
        Block(block_id="last", reading_order=1, raw_text="Last", page_number=2),
    ]
    source = Document(
        document_id=str(uuid4()), filename="act.pdf", actual_format="pdf", original_sha256=sha256(data).hexdigest()
    )
    document = source.model_copy(
        update={"pages": pages, "warnings": ("pdf_incomplete", "pdf_syntax", "pdf_page_count_unverified")}
    )
    result = Result(
        stages=(
            Stage(name="extraction", status="completed"),
            Stage(name="pdf_validation", status="completed"),
            Stage(name="ocr", status="completed"),
            Stage(name="paddle", status="completed"),
            Stage(name="deepseek", status="completed"),
            Stage(name="qwen", status="completed"),
        )
    )
    stream = BytesIO()
    write_artifact(stream, BytesIO(data), document, blocks, result)
    stream.seek(0)
    accepted = DocumentStore.validate(source, BytesIO(data), stream, result)
    assert accepted.warnings == document.warnings
    assert [page.method for page in accepted.pages] == ["ocr", "mixed"]


def test_cascade_still_rejects_truncated_or_empty_page() -> None:
    """После каскада по-прежнему отклоняет оборванный оригинал и страницу без текста."""
    data = _original()
    pages = (
        Page(number=1, width=240, height=120, content_type="scanned", method="ocr", coverage=1),
        Page(number=2, width=240, height=120, content_type="scanned", method="ocr", coverage=1),
    )
    source = Document(
        document_id=str(uuid4()), filename="act.pdf", actual_format="pdf", original_sha256=sha256(data).hexdigest()
    )
    document = source.model_copy(update={"pages": pages, "warnings": ("pdf_incomplete",)})
    result = Result(
        stages=(
            Stage(name="extraction", status="completed"),
            Stage(name="pdf_validation", status="completed"),
            Stage(name="ocr", status="completed"),
            Stage(name="paddle", status="completed"),
            Stage(name="deepseek", status="completed"),
            Stage(name="qwen", status="completed"),
        )
    )
    complete = [
        Block(block_id="first", reading_order=0, raw_text="First", page_number=1),
        Block(block_id="last", reading_order=1, raw_text="Last", page_number=2),
    ]
    broken = data.split(b"%%EOF")[0]
    broken_source = source.model_copy(update={"original_sha256": sha256(broken).hexdigest()})
    broken_document = document.model_copy(update={"original_sha256": broken_source.original_sha256})
    truncated = BytesIO()
    write_artifact(truncated, BytesIO(broken), broken_document, complete, result)
    truncated.seek(0)
    with pytest.raises(ValueError, match="оборван"):
        DocumentStore.validate(broken_source, BytesIO(broken), truncated, result)
    empty = BytesIO()
    write_artifact(empty, BytesIO(data), document, complete[:1], result)
    empty.seek(0)
    with pytest.raises(ValueError, match="необработанные|Неполная"):
        DocumentStore.validate(source, BytesIO(data), empty, result)


@pytest.mark.parametrize("last", ["ocr", "mixed"])
def test_partial_ocr_coverage_is_published(last: str) -> None:
    """Публикует страницу с частичным покрытием, если текст уже получен."""
    assert _validate(_original(), last=last).pages[1].method == last


def test_confirmed_blank() -> None:
    """Принимает пустую страницу после сверки с рендером оригинала."""
    assert len(_validate(_original(blank=True), last="blank").pages) == 2


@pytest.mark.parametrize("fmt", ["pdf", "png"])
@pytest.mark.parametrize("signal", ["reading", "flag", "stage", "retry", "confidence", "pending", "failed"])
def test_uncertain_ocr(fmt: str, signal: str) -> None:
    """Отклоняет только незавершённый или сорванный OCR, сомнение само по себе не блокирует публикацию."""
    from PIL import Image

    output = BytesIO()
    Image.new("RGB", (240, 120), "white").save(output, format=fmt.upper(), resolution=72)
    data = output.getvalue()
    box = BoundingBox(left=0, top=0, right=120, bottom=30)
    prep = Preparation(dpi=144)
    retry = Retry(engine="ocr", preparation=prep, region=box, warning="ocr_uncertain" if signal == "retry" else None)
    page = Page(number=1, width=240, height=120, content_type="scanned", method="ocr", coverage=1, retries=(retry,))
    source = Document(
        document_id=str(uuid4()), filename=f"scan.{fmt}", actual_format=fmt, original_sha256=sha256(data).hexdigest()
    )
    reading = Reading(
        text="Текст",
        bounding_box=box,
        preparation=prep,
        confidence=0.01 if signal == "confidence" else 0.9,
        uncertain=signal == "reading",
    )
    block = Block(
        block_id="line",
        reading_order=0,
        page_number=1,
        bounding_box=box,
        raw_text="Текст",
        quality_flags=("ocr_uncertain",) if signal == "flag" else (),
        readings=(reading,),
    )
    result = Result(
        stages=(
            Stage(
                name="ocr",
                status="pending" if signal == "pending" else "completed",
                warnings={"stage": ("ocr_uncertain",), "failed": ("ocr_failed",)}.get(signal, ()),
            ),
            Stage(name="pdf_validation", status="completed"),
        )
    )
    stream = BytesIO()
    write_artifact(stream, BytesIO(data), source.model_copy(update={"pages": (page,)}), [block], result)
    stream.seek(0)
    if signal in {"pending", "failed"}:
        with pytest.raises(ValueError, match="Не подтверждена .*OCR|обработки|Полнота"):
            DocumentStore.validate(source, BytesIO(data), stream, result)
    else:
        DocumentStore.validate(source, BytesIO(data), stream, result)


def test_server_accepts_extraction(tmp_path: Path) -> None:
    """Проверяет совместимость реального результата парсера и независимой проверки на сервере."""
    path = tmp_path / "act.pdf"
    path.write_bytes(_original())
    stream = BytesIO()
    doc = extract_file(path, stream)
    stream.seek(0)
    with path.open("rb") as original:
        _, result, _ = read_artifact(stream, original, lambda _: None)
        original.seek(0)
        stream.seek(0)
        assert DocumentStore.validate(doc, original, stream, result) == doc


@pytest.mark.parametrize("fmt,compatible", [("pdf", False), ("txt", True)])
def test_old_pipeline(fmt: str, compatible: bool) -> None:
    """Прежний PDF нуждается в анализе, остальные форматы сохраняют совместимость."""
    manifest = Manifest(
        schema_version=2,
        upload_id=str(uuid4()),
        processing_state="PROCESSED",
        document_id=str(uuid4()),
        filename=f"act.{fmt}",
        actual_format=fmt,
        original_sha256="a" * 64,
        original_size=10,
        artifact_size=123,
        artifact_sha256="b" * 64,
        pipeline_version="1.0",
        quality_report=Result(stages=(Stage(name="extraction", status="completed"),)),
    )
    assert manifest.compatible() is compatible
