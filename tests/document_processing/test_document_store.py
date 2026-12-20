"""Проверяет отказоустойчивость границы хранения до вызова обработчика."""

from hashlib import sha256
from io import BytesIO
from unittest.mock import Mock
from uuid import uuid4

import pytest
from minio import Minio

from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.servers.shared.documents.registry import Artifact, Registry
from src.admin.document_processing import Document


def test_store_rejects_insecure_client() -> None:
    """Не разрешает обращаться к серверу по HTTP или с коротким ключом SSE-C."""
    with pytest.raises(ValueError, match="HTTPS"):
        DocumentStore(Mock(spec=Registry), Minio("localhost", secure=False), "example")
    with pytest.raises(ValueError):
        DocumentStore(Mock(spec=Registry), Minio("localhost"), "example", b"short")


def test_wrong_digest_prevents_registration() -> None:
    """Не записывает непроверенные байты в бакет или реестр."""
    registry = Mock(spec=Registry)
    client = Minio("localhost")
    client.put_object = Mock()
    store = DocumentStore(registry, client, "example")
    doc = Document(
        document_id=str(uuid4()), filename="file.txt", actual_format="txt", original_sha256=sha256(b"one").hexdigest()
    )
    with pytest.raises(ValueError, match="Хеш"):
        store.register(doc, str(uuid4()), BytesIO(b"two"))
    registry.create_revision.assert_not_called()
    client.put_object.assert_not_called()


@pytest.mark.parametrize("bad_content", [b"", b"two", b"longer"])
def test_invalid_object_never_reaches_processor(bad_content: bytes) -> None:
    """Сверяет размер, хеш и закрытие ответа при отказе до повторной обработки."""
    registry = Mock(spec=Registry)
    registry.original.return_value.original = Artifact("original", "test", sha256(b"one").hexdigest(), 3)
    response = Mock()
    response.read.side_effect = [bad_content, b""]
    client = Minio("localhost")
    client.get_object = Mock(return_value=response)
    process = Mock()
    store = DocumentStore(registry, client, "example")
    with pytest.raises(ValueError, match="размер|Размер"):
        store.reprocess(str(uuid4()), process)
    process.assert_not_called()
    registry.save_result.assert_not_called()
    response.close.assert_called_once()
    response.release_conn.assert_called_once()


def test_rejects_result_of_another_revision() -> None:
    """Запрещает чтение чужого результата при отсутствии пары в реестре."""
    registry = Mock(spec=Registry)
    registry.artifacts.return_value = []
    store = DocumentStore(registry, Minio("localhost"), "example")
    consume = Mock()
    with pytest.raises(ValueError, match="отсутствует"):
        store.read(str(uuid4()), str(uuid4()), consume)
    consume.assert_not_called()
