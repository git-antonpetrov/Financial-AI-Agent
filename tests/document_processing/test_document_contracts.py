"""Проверяет ограничения формата документа независимо от способа доставки."""

import pytest
from pydantic import ValidationError

from src.admin.document_processing.contracts import Block, Document, Page, Result, Stage
from src.admin.document_processing.correction import Correction
from src.admin.document_processing.layout import BoundingBox
from src.admin.document_processing.ocr import Retry
from src.admin.document_processing.pdf import ProblemArea
from src.admin.document_processing.preprocessing import Preparation
from src.admin.document_processing.tables import Cell, Table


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
