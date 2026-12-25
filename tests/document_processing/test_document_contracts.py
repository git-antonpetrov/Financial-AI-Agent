"""Проверяет ограничения формата документа независимо от способа доставки."""

import hashlib
import json
from uuid import uuid4

import pytest
from pydantic import ValidationError

from src.admin.document_processing.contracts import (
    Block,
    BoundingBox,
    Cell,
    Correction,
    Document,
    Page,
    Preparation,
    ProblemArea,
    Result,
    Retry,
    Stage,
    Table,
)
from src.admin.document_processing.contracts.upload import (
    MAX_MANUAL_REASON_LENGTH,
    Manifest,
    Receipt,
    UploadOrigin,
)


def test_page_regions_round_trip() -> None:
    """Сохраняет результаты повторного прохода и отвергает область за краем страницы."""
    region = BoundingBox(left=3, top=4, right=70, bottom=25)
    retry = Retry(engine="ocr", preparation=Preparation(dpi=300, filters=("contrast",)), region=region)
    problem = ProblemArea(region=region, reason="Нечёткое изображение")
    page = Page(
        number=1,
        width=70,
        height=100,
        orientation=90,
        content_type="scanned",
        method="ocr",
        coverage=0.8,
        retries=(retry,),
        problem_areas=(problem,),
    )
    assert Page.model_validate_json(page.model_dump_json()) == page
    with pytest.raises(ValidationError):
        Page.model_validate({**page.model_dump(), "width": 69})
    with pytest.raises(ValidationError):
        Page.model_validate({**page.model_dump(), "orientation": False})


@pytest.mark.parametrize(
    "invalid",
    [
        {"original_sha256": "abcd"},
        {"filename": "../source.pdf"},
        {"schema_version": True},
        {"schema_version": 2},
        {"unexpected": "value"},
        {"document_id": " "},
    ],
)
def test_invalid_document(invalid: dict[str, object]) -> None:
    """Отклоняет неверные версии и повреждённые сведения об источнике."""
    header = dict(document_id="law", filename="law.pdf", actual_format="pdf", original_sha256="a" * 64)
    with pytest.raises(ValidationError):
        Document.model_validate(header | invalid)


def test_page_sequence() -> None:
    """Не допускает пропуска первой страницы."""
    page = Page(number=2, width=20, height=30, method="none", coverage=0, content_type="blank")
    with pytest.raises(ValidationError, match="последовательность страниц"):
        Document(document_id="law", filename="law.pdf", actual_format="pdf", original_sha256="a" * 64, pages=(page,))


def test_unpaginated_correction_history() -> None:
    """Проверяет последовательные смещения и сохранность исходника после отказа от опасной замены."""
    block = Block(
        block_id="text-1",
        reading_order=0,
        source_address="/section/p[1]",
        raw_text="Срок  7дней",
        normalized_text="Срок 7дней",
        corrected_text="Срок 7 дней",
        corrections=(
            Correction(offset=6, original="", replacement=" ", method="spacing", accepted=True),
            Correction(offset=5, original="7 дней", replacement="1 день", method="model", accepted=False),
        ),
    )
    restored = Block.model_validate_json(block.model_dump_json())
    assert restored.raw_text == "Срок  7дней"
    assert restored.page_number is None
    assert restored.corrected_text == "Срок 7 дней"
    with pytest.raises(ValidationError, match="не воспроизводится"):
        Block.model_validate({**block.model_dump(), "corrected_text": "Срок 1 день"})
    with pytest.raises(ValidationError, match="расходится"):
        Block.model_validate({**block.model_dump(), "normalized_text": "Срок 2дней"})


@pytest.mark.parametrize(
    "invalid",
    [
        {"source_address": None},
        {"parent_id": "b"},
        {"confidence": float("nan")},
        {"confidence": 1.1},
        {"reading_order": True},
        {"block_type": "table"},
        {"bounding_box": BoundingBox(left=0, top=0, right=1, bottom=1)},
    ],
)
def test_invalid_block(invalid: dict[str, object]) -> None:
    """Проверяет строгие типы, происхождение текста и согласованность блока."""
    block = dict(block_id="b", reading_order=0, raw_text="текст", source_address="body")
    with pytest.raises(ValidationError):
        Block.model_validate(block | invalid)


def test_table_cell_bounds() -> None:
    """Сохраняет объединённый заголовок и выявляет выход за пределы сетки."""
    cells = (Cell(row=0, column=0, column_span=2, text="Условия", header=True),)
    table = Table(rows=1, columns=2, cells=cells)
    block = Block(block_id="t", block_type="table", page_number=1, reading_order=0, raw_text="Условия", table=table)
    assert Block.model_validate_json(block.model_dump_json()).table == table
    with pytest.raises(ValidationError):
        Table(rows=1, columns=1, cells=cells)


def test_intersecting_merged_cells() -> None:
    """Различает касание и пересечение объединённых областей с большим числом строк."""
    left = Cell(row=0, column=0, row_span=10**9, column_span=2, text="Первая")
    right = Cell(row=1, column=2, text="Вторая")
    assert Table(rows=10**9, columns=3, cells=(left, right)).cells == (left, right)
    with pytest.raises(ValidationError, match="пересекаются"):
        Table(rows=10**9, columns=3, cells=(right, left, Cell(row=2, column=1, text="Ошибка")))


def test_repeated_stage_status() -> None:
    """Исключает два статуса одного этапа в итоговой записи."""
    with pytest.raises(ValidationError, match="Повторный статус"):
        Result(stages=(Stage(name="ocr", status="completed"), Stage(name="ocr", status="failed")))


def test_manifest_digest_backward_compatible_without_origin() -> None:
    """Гарантирует неизменность SHA-256 манифеста при отсутствии origin."""
    uid = str(uuid4())
    manifest = Manifest(
        upload_id=uid,
        schema_version=2,
        processing_state="RAW",
        filename="law.pdf",
        actual_format="pdf",
        original_sha256="a" * 64,
        original_size=128,
    )
    legacy_payload = json.loads(manifest.model_dump_json(exclude={"origin"}))
    assert "origin" not in legacy_payload
    legacy_json = manifest.model_dump_json(exclude={"origin"})
    assert manifest.digest() == hashlib.sha256(legacy_json.encode()).hexdigest()

    restored = Manifest.model_validate_json(legacy_json)
    assert restored.origin is None
    assert restored.digest() == manifest.digest()

    with_origin = manifest.model_copy(
        update={
            "origin": UploadOrigin(
                source_type="manual",
                reason="Плановое обновление",
                reason_language="ru",
            )
        }
    )
    assert with_origin.digest() != manifest.digest()


def test_upload_origin_normalization_and_validation() -> None:
    """Проверяет нормализацию пробелов, лимит 500 символов и правила по типам оснований."""
    empty_manual = UploadOrigin(source_type="manual", reason="   ", operator_comment="\t\n ")
    assert empty_manual.reason is None
    assert empty_manual.reason_language is None
    assert empty_manual.operator_comment is None

    manual = UploadOrigin(
        source_type="manual",
        reason="  " + "а" * MAX_MANUAL_REASON_LENGTH + "  ",
        reason_language="ru",
        operator_comment="  Комментарий  ",
    )
    assert manual.reason == "а" * MAX_MANUAL_REASON_LENGTH
    assert manual.operator_comment == "Комментарий"

    agent_origin = UploadOrigin(
        source_type="agent_request",
        request_ids=(12, 34),
        operator_comment="Согласовано",
    )
    assert agent_origin.request_ids == (12, 34)
    assert agent_origin.reason is None
    assert agent_origin.reason_language is None

    invalid_cases = [
        {"source_type": "manual", "reason": "a" * (MAX_MANUAL_REASON_LENGTH + 1), "reason_language": "ru"},
        {"source_type": "manual", "operator_comment": "b" * (MAX_MANUAL_REASON_LENGTH + 1)},
        {"source_type": "manual", "reason": "Текст без языка"},
        {"source_type": "manual", "reason_language": "ru"},
        {"source_type": "manual", "request_ids": (1,)},
        {"source_type": "agent_request", "request_ids": ()},
        {"source_type": "agent_request", "request_ids": (0,)},
        {"source_type": "agent_request", "request_ids": (-5,)},
        {"source_type": "agent_request", "request_ids": (True,)},
        {"source_type": "agent_request", "request_ids": (7, 7)},
        {"source_type": "agent_request", "request_ids": (7,), "reason": "Клиентский текст"},
        {"source_type": "agent_request", "request_ids": (7,), "reason_language": "en"},
    ]
    for payload in invalid_cases:
        with pytest.raises(ValidationError):
            UploadOrigin.model_validate(payload)


def test_receipt_origin_ids_backward_compatible() -> None:
    """Поддерживает прежние квитанции без origin_ids и новые квитанции с origin_ids."""
    base = {
        "upload_id": str(uuid4()),
        "receipt_id": str(uuid4()),
        "manifest_sha256": "b" * 64,
        "status": "queued",
        "original_offset": 10,
        "artifact_offset": 0,
        "route": "extraction",
        "document_id": str(uuid4()),
        "revision_id": str(uuid4()),
    }
    legacy = Receipt.model_validate(base)
    assert legacy.origin_ids is None

    oid = str(uuid4())
    modern = Receipt.model_validate({**base, "origin_ids": (oid,)})
    assert modern.origin_ids == (oid,)
    from_json = Receipt.model_validate_json(json.dumps({**base, "origin_ids": [oid]}))
    assert from_json.origin_ids == (oid,)


@pytest.mark.parametrize(
    "status",
    ["uploading", "queued", "running", "needs_review", "completed", "failed", "cancelled"],
)
def test_receipt_accepts_extended_statuses(status: str) -> None:
    """Принимает все допустимые статусы загрузки, включая needs_review и cancelled."""
    receipt = Receipt.model_validate(
        {
            "upload_id": str(uuid4()),
            "receipt_id": str(uuid4()),
            "manifest_sha256": "b" * 64,
            "status": status,
            "original_offset": 0,
            "artifact_offset": 0,
            "route": "extraction",
            "document_id": str(uuid4()),
            "revision_id": str(uuid4()),
        }
    )
    assert receipt.status == status
