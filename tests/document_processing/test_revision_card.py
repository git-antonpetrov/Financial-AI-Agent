"""Проверяет карточку редакции: итоговый текст и фрагменты исторической проверки."""

from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from uuid import uuid4

import pymupdf

from src.admin.document_processing import Block, Document, Page, Result, Stage, write_artifact
from src.admin.document_processing.contracts import BoundingBox
from src.admin.servers.app.services.document_admin import details
from src.admin.servers.shared.documents.registry import index_text
from tests.document_processing.test_document_review_and_cancel import _make_memory_store


class _Cursor:
    """Отдаёт заранее заданные строки карточки без PostgreSQL."""

    def __init__(self, result_id: str) -> None:
        """Запоминает идентификатор успешного результата."""
        self.result_id = result_id
        self._one: dict | None = None
        self._all: list[dict] = []

    def execute(self, sql: str, params=None) -> None:
        """Выбирает ответ по фрагменту запроса карточки."""
        compact = " ".join(sql.split())
        if "count(*) AS total" in compact:
            self._one = {"total": 0}
            self._all = []
        elif "document_origins" in compact:
            self._one = None
            self._all = []
        elif "processing_results" in compact:
            self._one = {"result_id": self.result_id, "successful": True}
            self._all = []
        else:
            self._one = None
            self._all = []

    def fetchone(self):
        """Возвращает одну строку последнего запроса."""
        return self._one

    def fetchall(self):
        """Возвращает все строки последнего запроса."""
        return list(self._all)

    def __iter__(self):
        """Позволяет читать категории и связи как курсор."""
        return iter(self._all)

    def __enter__(self):
        """Открывает курсор."""
        return self

    def __exit__(self, *_args) -> bool:
        """Закрывает курсор без подавления ошибки."""
        return False


class _Db:
    """Имитирует соединение реестра для details()."""

    def __init__(self, result_id: str) -> None:
        """Сохраняет идентификатор результата для курсора."""
        self.result_id = result_id

    def cursor(self, cursor_factory=None):
        """Создаёт курсор карточки."""
        del cursor_factory
        return _Cursor(self.result_id)

    def __enter__(self):
        """Открывает соединение."""
        return self

    def __exit__(self, *_args) -> bool:
        """Закрывает соединение без подавления ошибки."""
        return False


def test_details_shows_cascade_text() -> None:
    """Карточка возвращает итоговый текст Qwen, а не пустую структуру блоков."""
    with pymupdf.open() as pdf:
        pdf.new_page(width=240, height=120).insert_text((25, 50), "scan")
        original = pdf.tobytes()
    store, registry, revision = _make_memory_store(original)
    registry._revision = replace(revision, filename="scan.pdf", actual_format="pdf")
    page = Page(number=1, width=240, height=120, content_type="scanned", method="ocr", coverage=1)
    text = "Банковский договор 12500"
    block = Block(
        block_id="page-1",
        reading_order=0,
        page_number=1,
        source_address="page:1",
        raw_text=text,
        corrected_text=text,
    )
    report = Result(
        stages=(
            Stage(name="extraction", status="completed"),
            Stage(name="ocr", status="completed"),
            Stage(name="pdf_validation", status="completed"),
            Stage(name="paddle", status="completed"),
            Stage(name="deepseek", status="completed"),
            Stage(name="qwen", status="completed"),
        )
    )
    document = Document(
        document_id=revision.document_id,
        filename="scan.pdf",
        actual_format="pdf",
        original_sha256=sha256(original).hexdigest(),
        pages=(page,),
    )
    stream = BytesIO()
    write_artifact(stream, BytesIO(original), document, [block], report)
    stream.seek(0)
    result_id = store.save(revision.revision_id, stream)
    registry.db = _Db(result_id)
    card = details(store, revision.revision_id, {"status": "completed", "_generation": None})
    assert text in card["text"]
    assert "structure" not in card
    assert "page_quality" not in card
    assert "quality" not in card
    assert "review_items" not in card
    assert index_text(block) == text


def test_details_needs_review_returns_fragments() -> None:
    """Карточка needs_review отдаёт спорные фрагменты и идентификатор результата."""
    with pymupdf.open() as pdf:
        pdf.new_page(width=240, height=120).insert_text((25, 50), "scan")
        original = pdf.tobytes()
    store, registry, revision = _make_memory_store(original)
    registry._revision = replace(revision, filename="scan.pdf", actual_format="pdf")
    page = Page(number=1, width=240, height=120, content_type="scanned", method="ocr", coverage=1)
    text = "Банковский договор 12500"
    block = Block(
        block_id="page-1",
        reading_order=0,
        page_number=1,
        source_address="page:1",
        bounding_box=BoundingBox(left=20, top=40, right=180, bottom=70),
        raw_text=text,
        corrected_text=text,
        quality_flags=("correction_uncertain",),
    )
    report = Result(
        stages=(
            Stage(name="extraction", status="completed"),
            Stage(name="ocr", status="completed"),
            Stage(name="pdf_validation", status="completed"),
            Stage(name="paddle", status="completed"),
            Stage(name="deepseek", status="completed"),
            Stage(name="qwen", status="completed"),
        )
    )
    document = Document(
        document_id=revision.document_id,
        filename="scan.pdf",
        actual_format="pdf",
        original_sha256=sha256(original).hexdigest(),
        pages=(page,),
    )
    stream = BytesIO()
    write_artifact(stream, BytesIO(original), document, [block], report)
    stream.seek(0)
    result_id = store.save(revision.revision_id, stream)
    registry.db = _Db(result_id)
    card = details(store, revision.revision_id, {"status": "needs_review", "_generation": None})
    assert text in card["text"]
    assert card["review_result_id"] == result_id
    assert card["review_items"]
    fragment = card["review_items"][0]
    assert fragment["block_id"] == "page-1"
    assert fragment["span_start"] == 0
    assert fragment["span_end"] == len(text)
    assert "structure" not in card
    assert "page_quality" not in card
    assert "quality" not in card
    assert fragment.get("preview_png")


def test_pending_pdf_validation_is_rejected() -> None:
    """Не читает каскадный PDF, если проверка страниц осталась pending."""
    from src.admin.servers.shared.documents.store import DocumentStore

    with pymupdf.open() as pdf:
        pdf.new_page(width=240, height=120)
        original = pdf.tobytes()
    page = Page(number=1, width=240, height=120, content_type="scanned", method="ocr", coverage=1)
    document = Document(
        document_id=str(uuid4()),
        filename="scan.pdf",
        actual_format="pdf",
        original_sha256=sha256(original).hexdigest(),
        pages=(page,),
    )
    report = Result(
        stages=(
            Stage(name="extraction", status="completed"),
            Stage(name="ocr", status="completed"),
            Stage(name="pdf_validation", status="pending"),
            Stage(name="paddle", status="completed"),
            Stage(name="deepseek", status="completed"),
            Stage(name="qwen", status="completed"),
        )
    )
    block = Block(
        block_id="page-1",
        reading_order=0,
        page_number=1,
        source_address="page:1",
        raw_text="текст",
        corrected_text="текст",
    )
    stream = BytesIO()
    write_artifact(stream, BytesIO(original), document, [block], report)
    stream.seek(0)
    try:
        DocumentStore.validate(document, BytesIO(original), stream, report)
    except ValueError:
        return
    raise AssertionError("pending pdf_validation должен отклоняться")
