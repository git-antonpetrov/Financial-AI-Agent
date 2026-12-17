"""Проводит синтетические акты через подписанные HTTP-маршруты и реальную PostgreSQL."""

from contextlib import closing
from hashlib import sha256
from importlib import import_module
from io import BytesIO
import json
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import chromadb
import pytest

from src.admin_client.backend.core.crypto.signer import ZeroTrustClientSigner
from src.admin_server.core.document_slots import claim, finish
from src.admin_server.core.document_store import DocumentStore
from src.admin_server.core.registry import Registry
from src.admin_server.core.uploads import materialize
from src.admin_server.vectors.reindex import reindex
from src.document_processing import Block, Document, Result, Stage, write_artifact
from src.document_processing.tables import Cell, Table
from src.document_processing.upload import PIPELINE_VERSION, SIGNATURE_PREFIX, UPLOAD_PATH, Request
from tests.test_admin_mtls_and_rag import client_keypair, client_x509_cert, root_ca_fixture  # noqa: F401
from tests.test_admin_rag_search import _SEARCH, _authorized_headers, _verify_receipt, rag_system  # noqa: F401
from tests.test_document_registry import registries, registry_sessions  # noqa: F401
from tests.test_document_slots import _db
from tests.test_upload_queue import _chunk, _manifest, queue  # noqa: F401


@pytest.fixture
def legal_api(rag_system, queue, registry_sessions, client_keypair, client_x509_cert, root_ca_fixture, monkeypatch):  # noqa: F811
    """Разделяет ключи загрузки и чтения, подменяет MinIO и внешнюю модель векторов."""
    client, _, _, cert, reader, public, security = rag_system
    sessions, key, roles, database = registry_sessions
    api = import_module("routers.rag_search")
    upload = import_module("routers.document_upload")
    server = import_module("server")
    session = Mock()
    session.get_bind.return_value.dialect.name = "postgresql"
    monkeypatch.setitem(server.app.dependency_overrides, server.get_db, lambda: session)
    monkeypatch.setattr(api, "psycopg2", SimpleNamespace(connect=lambda **kwargs: _db(database, roles["admin_app"])))
    monkeypatch.setattr(api, "resolve_encryption_key", lambda: key)
    monkeypatch.setattr(upload, "dispatch", queue.handle)
    signer = ZeroTrustClientSigner(
        mode="software", key_pem=client_keypair[1], cert_pem=client_x509_cert[1], ca_cert_pem=root_ca_fixture[2]
    )
    chroma = chromadb.EphemeralClient()
    store = DocumentStore(Registry(sessions[1], key), queue.store.client, "uploads")

    def post(request):
        """Передаёт подписанное тело с заголовками проверенного клиента."""
        body = request.model_dump_json().encode()
        headers = signer.create_rag_request_headers(SIGNATURE_PREFIX + body)
        headers.update(
            {
                "X-Proxy-Secret": "synthetic-test-proxy",
                "X-Client-Cert-Verify": "SUCCESS",
                "X-Client-Cert-Subject": "CN=superadmin-workstation,O=FinancialAI",
                "X-Client-Cert-Serial": "100500",
            }
        )
        with monkeypatch.context() as patch:
            patch.setattr(security, "_trusted_root_ca_cache", root_ca_fixture[1])
            response = client.post(UPLOAD_PATH, content=body, headers=headers)
        assert response.status_code == 200, response.text

    def publish(lines, *, fail=False, excluded=False, table=None):
        """Загружает комплект, повторяет finish и проверяет результат выдачи задания."""
        data = "\n".join(lines).encode()
        document = Document(
            document_id=str(uuid4()),
            filename="приказ.txt",
            actual_format="txt",
            original_sha256=sha256(data).hexdigest(),
        )
        blocks = [
            Block(block_id=str(i), source_address=f"/{i}", reading_order=i, raw_text=line, corrected_text=line)
            for i, line in enumerate(lines)
        ]
        if table is not None:
            blocks[-1] = blocks[-1].model_copy(update={"block_type": "table", "table": table})
        report = Result(
            stages=tuple(Stage(name=n, status="completed") for n in ("extraction", "rules", "sage", "qwen", "verify"))
        )
        output = BytesIO()
        write_artifact(output, BytesIO(data), document, blocks, report)
        artifact = output.getvalue()
        m = _manifest(
            data,
            document_id=document.document_id,
            pipeline_version=PIPELINE_VERSION,
            quality_report=report,
            artifact_size=len(artifact),
            artifact_sha256=sha256(artifact).hexdigest(),
        )
        uid = m.upload_id
        post(Request(operation="begin", upload_id=uid, manifest=m))
        post(_chunk(uid, data))
        post(_chunk(uid, artifact, kind="artifact"))
        for _ in range(2):
            post(Request(operation="finish", upload_id=uid))
        with closing(_db(database, roles["document_app"])) as worker:
            task = claim(worker, uid)
            materialize(
                DocumentStore(Registry(sessions[3], key), queue.store.client, "uploads"), task.revision, task.result
            )
            finish(worker, task, "index", task.result)
        with closing(_db(database, roles["vector_app"])) as indexer:
            job = claim(indexer)
            assert job.revision == task.revision
            if excluded:
                with pytest.raises(ValueError, match="общий корпус"):
                    reindex(chroma, store, task.revision, lambda texts: pytest.fail("Передан закрытый документ"))
                assert store.registry.published(task.revision) is None
                finish(indexer, job, "retry")
            elif fail:
                with pytest.raises(ValueError, match="векторов"):
                    reindex(chroma, store, task.revision, lambda texts: [])
                finish(indexer, job, "retry")
            else:
                reindex(chroma, store, task.revision, lambda texts: [[1.0, 0.0] for _ in texts])
                finish(indexer, job, "completed")

    def fetch(query, day=None, status=200):
        """Проверяет ответ поиска или повторного чтения через подписанный канал."""
        method, path, body = (
            ("POST", _SEARCH, json.dumps(dict(query=query, as_of=day)).encode()) if day else ("GET", query, b"")
        )
        headers, canonical = _authorized_headers(cert, reader, method, path, body)
        response = client.request(method, path, content=body, headers=headers)
        assert response.status_code == status, response.text
        if status == 200:
            _verify_receipt(public, response, headers, canonical)
            return response.json()["hits"] if day else response.text

    return publish, fetch


def test_publication_boundary(legal_api):
    """Исключает старую норму при сбое Chroma, сохраняя историческую ссылку."""
    publish, fetch = legal_api
    act = "Федеральный закон от 07.08.2001 № 115-ФЗ"
    publish([act, "Статья 7. Кредитование.", "Вступает в силу с 01.01.2002."])
    before, after = "2025-05-31", "2025-06-01"
    old = fetch("Кредитование", before)[0]["source_url"]
    expired = fetch("Кредитование", after)[0]["source_url"]
    publish([act + " (ред. от 01.05.2025)", "Статья 7. Вклады.", "Редакция вступает в силу с 01.06.2025."], fail=True)
    assert fetch("Кредитование", after) == fetch("Вклады", after) == []
    assert "Кредитование" in fetch(old)
    fetch(expired, status=404)


def test_changes_respect_full_identity(legal_api):
    """Проверяет дубликат, отложенное основание и границы приостановления одной статьи."""
    publish, fetch = legal_api
    target = "Федерального закона от 07.08.2001 № 115-ФЗ"
    publish(
        [
            "Федеральный закон от 01.02.2025 № 42-ФЗ",
            f"Приостановить действие статьи 7 {target} с 01.05.2025 до 01.06.2025.",
            "Вступает в силу с 01.04.2025.",
        ]
    )
    act = [
        "Федеральный закон от 07.08.2001 № 115-ФЗ",
        "Статья 7. Кредитование.",
        "Статья 7.7. Депозит.",
        "Вступает в силу с 01.01.2002.",
    ]
    publish(act)
    publish(act)
    publish(["Федеральный закон от 25.07.2002 № 115-ФЗ", act[1], "Вступает в силу с 01.01.2003."])
    for day, count in [("2025-04-30", 2), ("2025-05-01", 1), ("2025-05-31", 1), ("2025-06-01", 2)]:
        assert len(fetch("Кредитование", day)) == count
        (hit,) = fetch("Депозит", day)
        text = fetch(hit["source_url"])
        assert "Депозит" in text and ("Кредитование" in text) == (count == 2)
    publish(
        [
            "Федеральный закон от 01.04.2025 № 43-ФЗ",
            f"Признать утратившей силу статью 7 {target} с 01.07.2025.",
            "Вступает в силу с 01.05.2025.",
        ]
    )
    assert len(fetch("Кредитование", "2025-07-01")) == 1
    assert "Кредитование" not in fetch(fetch("Депозит", "2025-07-01")[0]["source_url"])


def test_effective_edition_and_ambiguous_scope(legal_api):
    """Переключает редакцию по дате, оставляя спорную отмену главы без применения."""
    publish, fetch = legal_api
    act = "Федеральный закон от 07.08.2001 № 115-ФЗ"
    publish([act, "Статья 7. Вклады.", "Вступает в силу с 01.01.2002."])
    publish(
        [
            act + " (ред. от 01.02.2025)",
            "Статья 7. Переводы.",
            "Срок действия договора до 03.05.2025.",
            "Редакция вступает в силу с 01.05.2025.",
        ]
    )
    publish(
        [
            "Федеральный закон от 01.04.2025 № 45-ФЗ",
            "Признать утратившей силу главу 2 Федерального закона от 07.08.2001 № 115-ФЗ с 01.06.2025.",
            "Вступает в силу с 01.05.2025.",
        ]
    )
    assert "Вклады" in fetch(fetch("Вклады", "2025-04-30")[0]["source_url"])
    assert not fetch("Переводы", "2025-04-30")
    assert not fetch("Вклады", "2025-05-01")
    for day in ("2025-05-01", "2025-06-01"):
        (hit,) = fetch("Переводы", day)
        assert "Переводы" in fetch(hit["source_url"])


def test_structural_source(legal_api):
    """Возвращает родителя, исключение и удалённое приложение с привязкой к позиции в редакции."""
    publish, fetch = legal_api
    publish(
        [
            "Федеральный закон от 07.08.2001 № 115-ФЗ",
            "Статья 7. Переводы.",
            "1. Условие предоставления услуги.",
            "1) Идентификация согласно приложению 1.",
            "Исключение для тестовых переводов.",
            *[f"Пояснение {i}." for i in range(10)],
            "Приложение 1.",
            "1. Порядок проверки.",
            "2. Тарифы юридических лиц.",
            "3. Тарифы ИП.",
            "Вступает в силу с 01.01.2002.",
        ]
    )
    hit = fetch("Идентификация", "2025-01-01")[0]
    source = fetch(hit["source_url"])
    assert hit["source_url"] in source
    assert "Статья 7 / Часть 1 / Пункт 1" in source
    assert "Тарифы юридических лиц" in source and "Тарифы ИП" in source
    assert all(part in source for part in ("Условие предоставления", "Исключение", "Порядок проверки", "/3"))


def test_reference_material(legal_api):
    """Допускает справочный материал без придумывания реквизитов закона."""
    publish, fetch = legal_api
    publish(
        [
            "Памятка Банка России о цифровом рубле",
            "Федеральный закон от 07.08.2001 № 115-ФЗ",
            "Особенности подключения кошелька.",
        ]
    )
    hit = fetch("подключения", "2026-12-17")[0]
    assert "Памятка" in fetch(hit["source_url"])


def test_private_statement(legal_api):
    """Отказывает в публикации выписки до передачи текста модели."""
    publish, fetch = legal_api
    publish(["Выписка по счёту клиента Иванова", "Текущий баланс: 120 руб."], excluded=True)
    assert fetch("Иванова", "2026-12-17") == []


def test_private_table_after_public_batch(legal_api):
    """Блокирует первую отправку, если баланс встречается лишь в сетке последней таблицы."""
    publish, fetch = legal_api
    table = Table(
        rows=2,
        columns=1,
        cells=(
            Cell(row=0, column=0, text="Показатель", header=True),
            Cell(row=1, column=0, text="Текущий баланс: 120 руб."),
        ),
    )
    publish(["Памятка", *(["Описание"] * 32), "Данные"], table=table, excluded=True)
    assert fetch("Памятка", "2026-12-17") == []
