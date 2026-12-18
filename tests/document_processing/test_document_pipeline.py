"""Проверяет обмен результатами обработки между локальной станцией и сервером."""

from collections.abc import Iterator
from hashlib import sha256
from io import BytesIO
from pathlib import Path

import pytest

from src.admin.client.backend.document_artifact import save_artifact
from src.admin.document_processing import Block, Checkpoint, Document, Page, Result, Stage, read_artifact, write_artifact
from src.admin.document_processing.correction import Correction
from src.admin.document_processing.layout import BoundingBox

SOURCE = "Заголовок\nлереработка\n".encode()
DOCUMENT = Document(
    document_id="doc", filename="a.txt", actual_format="txt", original_sha256=sha256(SOURCE).hexdigest()
)
RESULT = Result(stages=(Stage(name="extraction", status="completed"),))
TITLE = Block(block_id="title", reading_order=0, source_address="line:1", raw_text="Заголовок\n", block_type="section")
BODY = Block(
    block_id="body",
    reading_order=1,
    source_address="line:2",
    parent_id="title",
    raw_text="лереработка\n",
    corrected_text="переработка\n",
    corrections=(Correction(offset=0, original="л", replacement="п", method="dictionary", accepted=True),),
)


def _artifact() -> bytes:
    """Готовит документ с двумя блоками и журналом правок."""
    output = BytesIO()
    write_artifact(output, BytesIO(SOURCE), DOCUMENT, (TITLE, BODY), RESULT)
    return output.getvalue()


def test_sidecar_to_server(tmp_path: Path) -> None:
    """Сверяет байты общего формата, исходный текст и результат применения правки."""
    original = tmp_path / "a.txt"
    original.write_bytes(SOURCE)
    target = tmp_path / "result.jsonl"
    checkpoint = save_artifact(original, target, DOCUMENT, iter((TITLE, BODY)), RESULT)
    assert target.read_bytes() == _artifact()
    blocks = []
    with target.open("rb") as stream, original.open("rb") as source:
        assert read_artifact(stream, source, blocks.append) == (DOCUMENT, RESULT, checkpoint)
    assert blocks == [TITLE, BODY]
    assert "".join(block.raw_text for block in blocks).encode() == SOURCE
    assert blocks[1].corrected_text == "переработка\n"


def test_local_failure_preserves_previous_artifact(tmp_path: Path) -> None:
    """Защищает исходный файл и предыдущую версию при ошибке посреди записи."""
    original = tmp_path / "a.txt"
    original.write_bytes(SOURCE)
    target = tmp_path / "result.jsonl"
    target.write_bytes(b"previous")
    with pytest.raises(ValueError, match="совпадает с оригиналом"):
        save_artifact(original, original, DOCUMENT, (TITLE,), RESULT)
    with pytest.raises(ValueError, match="порядок"):
        save_artifact(original, target, DOCUMENT, (TITLE, TITLE), RESULT)
    assert original.read_bytes() == SOURCE
    assert target.read_bytes() == b"previous"
    assert set(tmp_path.iterdir()) == {original, target}


@pytest.mark.parametrize("case", ["hash", "cut", "extra", "version", "text", "status", "missing", "duplicate"])
def test_reject_before_consumer(case: str) -> None:
    """Не передаёт даже первый блок, если повреждена любая часть результата."""
    data = _artifact()
    lines = data.splitlines(keepends=True)
    altered = {
        "hash": data,
        "cut": data[:-1],
        "extra": data + b"\n",
        "version": data.replace(b'"schema_version":1', b'"schema_version":2'),
        "text": data.replace("Заголовок".encode(), b"changed"),
        "status": data.replace(b'"completed"', b'"failed"'),
        "missing": b"".join(lines[:2] + lines[3:]),
        "duplicate": data.replace(b'"schema_version":1', b'"schema_version":2,"schema_version":1'),
    }[case]
    received = []
    with pytest.raises(ValueError):
        read_artifact(BytesIO(altered), BytesIO(b"changed" if case == "hash" else SOURCE), received.append)
    assert received == []


@pytest.mark.parametrize(
    "bad", [{"block_id": "title"}, {"parent_id": "unknown"}, {"reading_order": 4}, {"page_number": 1}]
)
def test_invalid_block_reference(bad: dict) -> None:
    """Отклоняет ошибочные ссылки, повтор идентификатора и разрывы порядка."""
    with pytest.raises(ValueError):
        write_artifact(BytesIO(), BytesIO(SOURCE), DOCUMENT, (TITLE, BODY.model_copy(update=bad)), RESULT)


def test_page_geometry() -> None:
    """Проверяет реальную привязку к странице и границы области."""
    page = Page(number=1, width=100, height=120, content_type="digital", method="native", coverage=1)
    document = DOCUMENT.model_copy(update={"pages": (page,), "actual_format": "pdf"})
    block = Block(block_id="a", raw_text="1", page_number=1, reading_order=0)
    write_artifact(BytesIO(), BytesIO(SOURCE), document, [block], RESULT)
    for invalid in (TITLE, block.model_copy(update={"bounding_box": BoundingBox(left=0, top=0, right=101, bottom=1)})):
        with pytest.raises(ValueError):
            write_artifact(BytesIO(), BytesIO(SOURCE), document, [invalid], RESULT)


def test_resume_after_interruption() -> None:
    """Восстанавливает подтверждённую часть и отбрасывает оборванный хвост без потери родителя."""
    saved: list[Checkpoint] = []
    output = BytesIO()

    def interrupted() -> Iterator[Block]:
        """Проверяет потоковую фиксацию до запроса следующего блока."""
        yield TITLE
        assert saved[0].next_order == 1
        raise InterruptedError

    with pytest.raises(InterruptedError):
        write_artifact(output, BytesIO(SOURCE), DOCUMENT, interrupted(), RESULT, on_checkpoint=saved.append)
    output.write(b'{"block_id":')
    checkpoint = Checkpoint.model_validate_json(saved[0].model_dump_json())
    damaged = BytesIO(output.getvalue().replace(b"line:1", b"line:2"))
    before = damaged.getvalue()
    with pytest.raises(ValueError, match="Контрольная точка"):
        write_artifact(damaged, BytesIO(SOURCE), DOCUMENT, [BODY], RESULT, resume=checkpoint)
    assert damaged.getvalue() == before
    write_artifact(output, BytesIO(SOURCE), DOCUMENT, [BODY], RESULT, resume=checkpoint)
    assert output.getvalue() == _artifact()
