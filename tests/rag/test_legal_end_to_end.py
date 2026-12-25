"""Проводит синтетические акты через подписанные HTTP-маршруты и реальную PostgreSQL."""

from contextlib import closing
from hashlib import sha256
from importlib import import_module
from io import BytesIO
import json
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

from fastapi.testclient import TestClient
import os

import chromadb
import pytest

from src.admin.client.backend.security.signing.signer import ZeroTrustClientSigner
from src.admin.servers.rag.workers.shared.document_slots import claim, finish
from src.admin.servers.rag.workers.vectors.reindex import reindex
from src.admin.servers.shared.documents.registry import Registry
from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.servers.shared.documents.uploads import materialize
from src.admin.document_processing import Block, Document, Result, Stage, write_artifact
from src.admin.document_processing.contracts import Cell, Table
from src.admin.document_processing.contracts.upload import PIPELINE_VERSION, SIGNATURE_PREFIX, UPLOAD_PATH, Request
from tests.admin_server.test_admin_mtls_and_rag import client_keypair, client_x509_cert, root_ca_fixture  # noqa: F401
from tests.admin_server.test_admin_rag_search import _SEARCH, _authorized_headers, _verify_receipt, rag_system  # noqa: F401
from tests.document_processing.test_document_registry import registries, registry_sessions  # noqa: F401
from tests.document_processing.test_document_slots import _db
from tests.rag.test_hybrid_semantic import local_chroma
from tests.document_processing.test_upload_queue import _chunk, _manifest, queue  # noqa: F401


@pytest.fixture
def legal_api(rag_system, queue, registry_sessions, client_keypair, client_x509_cert, root_ca_fixture, monkeypatch):  # noqa: F811
    """Разделяет ключи загрузки и чтения, подменяет MinIO и внешнюю модель векторов."""
    client, _, _, cert, reader, public, _ = rag_system
    admin_client = TestClient(import_module("src.admin.servers.app.app").app)
    sessions, key, roles, database = registry_sessions
    api = import_module("src.admin.servers.rag.api.routers.search")
    upload = import_module("src.admin.servers.app.routers.document_upload")
    rag_server = import_module("src.admin.servers.rag.api.app")
    shared_db = import_module("src.admin.servers.shared.db.database")
    session = Mock()
    session.get_bind.return_value.dialect.name = "postgresql"
    monkeypatch.setitem(rag_server.app.dependency_overrides, shared_db.get_db, lambda: session)
    monkeypatch.setattr(api, "connect_sync", lambda **kwargs: _db(database, roles["rag_api_app"]))
    monkeypatch.setattr(api, "resolve_encryption_key", lambda: key)

    def dispatch(owner, request, *, uploaded_by=None, actor=None, meta=None):
        """Сохраняет метаданные маршрута при использовании тестовой очереди."""
        receipt = queue.handle(owner, request, uploaded_by=uploaded_by, actor=actor)
        if meta is not None:
            meta.update(origins_created=queue.last_origins_created, uploaded_by=queue.last_uploaded_by)
        return receipt

    monkeypatch.setattr(upload, "dispatch", dispatch)
    from tests.helpers.crypto_material import bind_windows_certificate

    identity = bind_windows_certificate(monkeypatch, client_x509_cert[1], root_ca_fixture[2], client_keypair[0])
    signer = ZeroTrustClientSigner(mode="windows_store", windows_identity=identity)
    chroma = chromadb.EphemeralClient()
    semantic = import_module("src.admin.servers.rag.engine.semantic")
    # EphemeralClient разделяет хранилище в процессе. Каждой временной PostgreSQL
    # нужен собственный ANN, иначе HNSW строит граф по данным предыдущих тестов.
    index = "test-" + uuid4().hex
    monkeypatch.setattr(semantic, "INDEX", index)
    monkeypatch.setattr(import_module(reindex.__module__), "INDEX", index)

    def offline(query, category, generations):
        """Исключает обращения к сети в проверках дат и прав."""
        raise ConnectionError

    online = semantic.nearest
    monkeypatch.setattr(semantic, "nearest", offline)
    store = DocumentStore(Registry(sessions[1], key), queue.store.client, "uploads")

    from src.admin.servers.app.security.auth import create_access_token
    from src.admin.servers.app.security.rbac import Role

    upload_token = create_access_token({"sub": "admin"}, role=Role.SUPERADMIN)

    def post(request):
        """Передаёт подписанное тело с заголовками проверенного клиента."""
        body = request.model_dump_json().encode()
        headers = signer.create_rag_request_headers(SIGNATURE_PREFIX + body)
        headers.update(
            {
                "Authorization": f"Bearer {upload_token}",
                "X-Proxy-Secret": os.environ["PROXY_APP_SECRET"],
                "X-Client-Cert-Verify": "SUCCESS",
                "X-Client-Cert-Subject": "CN=superadmin-workstation,O=FinancialAI",
                "X-Client-Cert-Serial": "100500",
            }
        )
        with monkeypatch.context() as patch:
            patch.setattr("src.admin.servers.shared.security.x509._trusted_root_ca_cache", root_ca_fixture[1])
            response = admin_client.post(UPLOAD_PATH, content=body, headers=headers)
        assert response.status_code == 200, response.text
        return response.json()["receipt"]["receipt"]

    def publish(lines, *, embed=None, fail=False, excluded=False, table=None, duplicate_of=None):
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
            stages=tuple(Stage(name=n, status="completed") for n in ("extraction", "paddle", "deepseek", "qwen"))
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
        complete = Request(operation="finish", upload_id=uid)
        receipt = post(complete)
        assert post(complete) == receipt
        with closing(_db(database, roles["document_app"])) as worker:
            task = claim(worker, uid)
            if duplicate_of is not None:
                assert receipt["status"] == "completed"
                assert receipt["revision_id"] == duplicate_of
                assert task is None
                return duplicate_of
            assert task is not None and task.revision == receipt["revision_id"]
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
                reindex(chroma, store, task.revision, embed or (lambda texts: [[1.0, 0.0] for _ in texts]))
                finish(indexer, job, "completed")
        return task.revision

    def fetch(query, day=None, status=200, *, category=None, full=False, operation=None):
        """Проверяет ответ поиска или повторного чтения через подписанный канал."""
        method, path, body = (
            ("POST", _SEARCH, json.dumps(dict(query=query, as_of=day, category=category)).encode())
            if day
            else ("GET", query, b"")
        )
        if operation:
            method, path, body = "POST", _SEARCH, json.dumps(dict(operation=operation, source=query)).encode()
        headers, canonical = _authorized_headers(cert, reader, method, path, body)
        response = client.request(method, path, content=body, headers=headers)
        assert response.status_code == status, response.text
        if status == 200:
            _verify_receipt(public, response, headers, canonical)
            if full:
                return response.json()
            return response.json()["hits"] if day or operation else response.text

    fetch.chroma = chroma
    fetch.semantic = semantic
    fetch.online = online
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
    revision = publish(act)
    publish(act, duplicate_of=revision)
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
        history = fetch(hit["source_url"], operation="rag_history")
        assert [r["revision_date"] for r in history] == ["2025-02-01", "2001-08-07"]
        assert "Вклады" in fetch(history[1]["source_url"])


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
    path, _, day = hit["source_url"].rsplit(".", 2)
    fetch(f"{path}.{day}", status=422)
    fetch(f"{path}.{day}", operation="rag_relations", status=422)
    links = fetch(hit["source_url"], operation="rag_relations")
    assert links and all(link["snippet"] in fetch(link["source_url"]) for link in links)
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


@pytest.mark.parametrize("repeated", [True, False])
def test_semantic_api(legal_api, monkeypatch, repeated):
    """Проверяет реальную Chroma и подписанный поиск перефразировки, кеш и порционное чтение."""
    publish, fetch = legal_api
    target = "При утере платёжного средства незамедлительно уведомите эмитента."
    question = "Кому позвонить, когда пропала карточка?"
    day = "2026-01-01"

    def encode(texts):
        """Имитирует векторизацию разных абзацев, не передавая их внешней модели."""
        return [
            [0.0, 1.0] if target in text else [1.0, int(sha256(text.encode()).hexdigest()[:4], 16) / 131072]
            for text in texts
        ]

    intro = ["Пояснение"] * 250 if repeated else [f"Пояснение {i}" for i in range(250)]
    publish(["Памятка", *intro, target, *[f"Описание {i}" for i in range(65)]], embed=encode)
    shared = fetch.chroma.get_collection(fetch.semantic.INDEX, embedding_function=None)
    assert shared.count() == (68 if repeated else 317)
    monkeypatch.setattr(fetch.semantic, "nearest", fetch.online)
    monkeypatch.setattr(fetch.semantic, "client", lambda: local_chroma(fetch.semantic, fetch.chroma))
    embedding = Mock(return_value=[0.0, 1.0])
    monkeypatch.setattr(fetch.semantic, "embed_query", embedding)
    result = fetch(question, day, category="memos", full=True)
    assert result["status"] == "ok" and not result["unavailable"]
    (hit,) = result["hits"]
    assert target in hit["snippet"] and "/251" in hit["locator"]
    assert target in fetch(hit["source_url"])
    page = fetch(hit["source_url"].replace("." + day, ".33." + day))
    assert "Описание 32" in page and "Описание 31" not in page
    assert fetch(question, day, category="memos") == [hit]
    embedding.assert_called_once_with(question)
    assert fetch(question, day, category="brokers", full=True)["status"] == "empty"
    assert fetch(question, "2025-01-01", category="memos")
    assert embedding.call_count == 2
    publish(["Памятка", "Новые правила."])
    assert fetch(question, day, category="memos")
    assert embedding.call_count == 3


def test_lexical_api(legal_api, monkeypatch):
    """Разделяет статьи и различает частичную выдачу, пустой результат и отказ обоих каналов."""
    publish, fetch = legal_api
    day = "2026-01-01"
    publish(
        [
            "Федеральный закон от 07.08.2001 № 115-ФЗ",
            "Статья 7. Условия вклада.",
            "Статья 7.7. Условия вкладов.",
            "Вступает в силу с 01.01.2002.",
        ]
    )
    result = fetch("депозиты ст. 7 115-ФЗ от 07.08.2001", day, full=True)
    assert result["status"] == "partial" and result["unavailable"] == ["semantic"]
    (hit,) = result["hits"]
    assert hit["path"] == "Статья 7"
    assert fetch("ст. 7.7 115-ФЗ", day)[0]["path"] == "Статья 7.7"
    legal = import_module("src.admin.servers.rag.engine.validity")
    monkeypatch.setattr(legal, "search", Mock(side_effect=RuntimeError))
    fetch("депозит", day, status=503)
    monkeypatch.setattr(fetch.semantic, "nearest", lambda *args: [(hit["version"].split(".")[0], 1)])
    assert fetch("вклады", day, full=True)["unavailable"] == ["fts"]


def test_large_registry_api(legal_api, registries):  # noqa: F811
    """Подтверждает выдачу за пределами прежних 200 документов и 8 МиБ текста."""
    from tests.rag.test_legal_registry import _index

    publish, fetch = legal_api
    publish(["Памятка", "Аккредитив"])
    for number in range(200):
        _index(registries, f"Памятка {number}\n" + "Справочныйматериал " * 1200)
    with registries[0].db as db, db.cursor() as cursor:
        cursor.execute("SELECT count(*),sum(size) FROM document_registry.artifacts WHERE kind='original'")
        count, size = cursor.fetchone()
        assert count > 200 and size > 8 * 1024 * 1024
    assert fetch("Аккредитив", "2026-01-01")[0]["snippet"] == "Аккредитив"


def test_registry_dashboard(legal_api, registry_sessions, queue, monkeypatch):  # noqa: F811
    """Проверяет RBAC, сохранение лимита и повтор через реальную очередь без удаления публикации."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    registry = import_module("src.admin.servers.app.routers.document_registry")
    security = import_module("src.admin.servers.app.security")
    app = FastAPI()
    app.include_router(registry.router)
    sessions, key, roles, database = registry_sessions
    monkeypatch.setattr(registry, "registry_connection", lambda: closing(_db(database, roles["admin_app"])))
    monkeypatch.setattr(registry, "resolve_encryption_key", lambda: key)
    monkeypatch.setattr(registry, "open_registry_store", lambda db: queue.store)
    publish, _ = legal_api
    lines = ["Федеральный закон от 07.08.2001 № 115-ФЗ", "Статья 7. Кредитование.", "Вступает в силу с 01.01.2002."]
    publish(lines)
    client = TestClient(app, raise_server_exceptions=True)
    limit = "/api/documents/processing-limit"
    url = "/api/documents/registry"
    app.dependency_overrides[security.get_current_user] = lambda: security.CurrentUser("test", "auditor")
    assert client.get(limit).json() == {"limit": 1}
    assert client.put(limit, json={"limit": 2}).status_code == 403
    row, = client.get(url).json()["items"]
    assert row["publication"] == "published" and row["legal_status"] == "applicable"
    path = url + "/" + row["revision_id"]
    assert client.get(path + "/status").json() == row
    card = client.get(path).json()
    assert lines[1] in card["text"] and card["requisites"]
    assert "structure" not in card and "quality" not in card
    assert client.get(path + "/original").content == "\n".join(lines).encode()
    assert client.post(path + "/reprocess").status_code == 403
    app.dependency_overrides[security.get_current_user] = lambda: security.CurrentUser("test", "operator")
    for value in (False, 0, 1.5, "2", 33):
        assert client.put(limit, json={"limit": value}).status_code == 422
    assert client.put(limit, json={"limit": 2}).json() == {"limit": 2}
    assert client.get(limit).json() == {"limit": 2}
    assert client.post(path + "/reindex").json() == {"status": "queued"}
    assert client.post(path + "/reprocess").status_code == 409
    assert client.get(path + "/status").json()["publication"] == "published"
    with sessions[0], sessions[0].cursor() as cur:
        cur.execute("SELECT upload_id FROM document_registry.uploads")
        uid = cur.fetchone()[0]
    with closing(_db(database, roles["document_app"])) as worker:
        task = claim(worker, uid)
        assert task.result
        finish(worker, task, "index", task.result)
    with closing(_db(database, roles["vector_app"])) as vector:
        finish(vector, claim(vector), "completed")
    assert client.post(path + "/reprocess").json() == {"status": "queued"}
    with closing(_db(database, roles["document_app"])) as worker:
        task = claim(worker, uid)
        assert task.result is None
        with worker, worker.cursor() as cur:
            cur.execute("UPDATE document_registry.uploads SET progress='ocr' WHERE upload_id=%s", (uid,))
        assert client.get(path + "/status").json()["stage"] == "ocr"

    # Неудавшаяся индексация нового результата не должна подменять данные публикации.
    from src.admin.servers.rag.engine.validity import stage_stream
    from tests.document_processing.test_document_registry import _save

    admin, vector = Registry(sessions[0], key), Registry(sessions[1], key)
    rev = row["revision_id"]
    _save(admin, admin.original(rev).document_id, rev)
    generation, _ = vector.start_index(rev)
    other = "Федеральный закон от 01.04.2024 № 45-ФЗ. Вступает в силу с 01.01.2025."
    block = Block(block_id="1", source_address="/1", reading_order=0, raw_text=other)
    stage_stream(vector, generation, BytesIO(block.model_dump_json().encode() + b"\n"))
    vector.finish_index(generation, False)
    retry = client.get(path).json()
    assert retry["stage"] == "ocr" and retry["publication"] == "published"
    for field in ("requisites", "text", "revisions", "categories", "relations", "issues"):
        assert retry[field] == card[field]
