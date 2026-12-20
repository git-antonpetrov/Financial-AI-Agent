"""Проверяет серверную валидацию клиентских журналов коррекции."""

from hashlib import sha256
from io import BytesIO
from uuid import uuid4

import pytest

from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.document_processing import Block, Document, Result, Stage, write_artifact
from src.admin.document_processing.correction import Correction


def _validate(block: Block, *, status: str = "completed") -> Document:
    data = block.raw_text.encode()
    doc = Document(
        filename="test.txt", actual_format="txt", original_sha256=sha256(data).hexdigest(), document_id=str(uuid4())
    )
    result = Result(stages=(Stage(name="rules", status="completed"), Stage(name="verify", status=status)))
    output = BytesIO()
    write_artifact(output, BytesIO(data), doc, [block], result)
    output.seek(0)
    return DocumentStore.validate(doc, BytesIO(data), output, result)


def _block(raw: str, **changes) -> Block:
    return Block(block_id="b", reading_order=0, source_address="line:1", raw_text=raw, **changes)


@pytest.mark.parametrize("raw,new", [("12", "13"), ("не", "ни"), ("право", "обязанность")])
def test_replay_not_sufficient(raw, new):
    """Даже воспроизводимый журнал не разрешает замену защищённых элементов."""
    patch = Correction(offset=0, original=raw, replacement=new, accepted=True, method="qwen")
    with pytest.raises(ValueError, match="коррекция"):
        _validate(_block(raw, corrected_text=new, corrections=(patch,)))
    with pytest.raises(ValueError, match="нормализация"):
        _validate(_block(raw, normalized_text=new, corrected_text=new))


def test_missing_or_pending():
    """Успешный статус без проверенного текста недостаточен."""
    with pytest.raises(ValueError, match="коррекция"):
        _validate(_block("докумеит"))
    with pytest.raises(ValueError, match="коррекция"):
        _validate(_block("докумеит", corrected_text="докумеит"))
    block = _block("документ", corrected_text="документ")
    with pytest.raises(ValueError, match="коррекция"):
        _validate(block, status="pending")
    assert _validate(block).filename == "test.txt"
