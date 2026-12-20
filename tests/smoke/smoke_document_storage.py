"""Проверяет повторную обработку и индексацию на одноразовых сервисах из smoke_document_services."""

from datetime import date
from hashlib import sha256
from io import BytesIO
import os
from secrets import token_bytes
from typing import BinaryIO
from unittest.mock import patch
from uuid import uuid4

from chromadb.api import ClientAPI
from minio import Minio
from psycopg2.errors import InsufficientPrivilege
from psycopg2.extensions import connection

from src.admin.servers.rag.engine import hybrid, semantic
from src.admin.servers.rag.workers.vectors.reindex import published_collection, reindex
from src.admin.servers.shared.documents.registry import Registry, StaleGenerationError
from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.servers.shared.legal.validity import generations, read, search
from src.admin.document_processing import Block, Document, Page, Result, Stage, write_artifact
from tests.helpers.pdf_sample import sample_pdf


def run(
    admin_connection: connection, vector_connection: connection, minio_client: Minio, chroma_client: ClientAPI
) -> None:
    """Выполняет полный цикл под двумя разными прикладными ролями без внешних эмбеддингов."""
    bucket = f"documents-{uuid4().hex}"
    minio_client.make_bucket(bucket)
    key, sse = token_bytes(32), token_bytes(32)
    admin = DocumentStore(Registry(admin_connection, key), minio_client, bucket, sse)
    vector = DocumentStore(Registry(vector_connection, key), minio_client, bucket, sse)
    with admin_connection, admin_connection.cursor() as cursor:
        cursor.execute("CREATE TABLE public.documents (short_name text, status text)")
        cursor.execute("INSERT INTO public.documents VALUES ('example', 'repealed')")
        cursor.execute("CREATE TABLE public.audit_logs (action text, status text, details text)")
        cursor.execute(
            """INSERT INTO public.audit_logs VALUES ('RAG_DOCUMENTS_DELETE_SUBMITTED','SUCCESS',
               '{"agent":"main","short_names":["example"]}')"""
        )
    legacy = chroma_client.create_collection(name="knowledge-main", embedding_function=None)
    legacy.add(ids=["old"], embeddings=[[1.0, 0.5]], metadatas=[{"short_name": "example"}])
    for db, statement in (
        (vector_connection, "DELETE FROM document_registry.artifacts"),
        (admin_connection, "UPDATE document_registry.index_generations SET status='ready'"),
    ):
        try:
            with db, db.cursor() as cursor:
                cursor.execute(statement)
        except InsufficientPrivilege:
            continue
        raise AssertionError("Прикладная роль превысила полномочия.")
    revision = str(uuid4())
    original = sample_pdf()
    text = "Синтетическая страница"
    page = Page(number=1, width=120, height=100, content_type="scanned", method="ocr", coverage=1.0)
    document = Document(
        document_id=str(uuid4()),
        filename="example.pdf",
        actual_format="pdf",
        original_sha256=sha256(original).hexdigest(),
        pages=(page,),
    )
    result = Result(stages=(Stage(name="ocr", status="completed"), Stage(name="pdf_validation", status="completed")))

    def process(source: BinaryIO, output: BinaryIO) -> None:
        """Формирует тестовый блок после повторного открытия исходного объекта."""
        assert source.read() == original
        source.seek(0)
        block = Block(block_id="one", reading_order=0, page_number=1, raw_text=text)
        write_artifact(output, source, document, [block], result)

    def embed(texts: list[str]) -> list[list[float]]:
        """Заменяет только сетевой вызов модели векторизации."""
        assert texts == [text]
        return [[1.0, 0.5]]

    admin.register(
        document.model_copy(update={"document_id": document.document_id.upper()}), revision.upper(), BytesIO(original)
    )
    admin.register(document, revision, BytesIO(original))
    initial = {item.object_name for item in minio_client.list_objects(bucket, recursive=True)}
    conflict = document.model_copy(update={"original_sha256": sha256(b"conflict").hexdigest()})
    try:
        admin.register(conflict, revision.upper(), BytesIO(b"conflict"))
    except ValueError as error:
        assert "уже связана" in str(error)
    else:
        raise AssertionError("Редакция приняла другой оригинал.")
    assert {item.object_name for item in minio_client.list_objects(bucket, recursive=True)} == initial
    other = str(uuid4())
    admin.register(document, other, BytesIO(original))
    assert admin.registry.original(revision).original == admin.registry.original(other).original
    assert vector.registry.published(revision) is None
    try:
        published_collection(chroma_client, vector, revision)
    except ValueError as error:
        assert "нет опубликованного" in str(error)
    else:
        raise AssertionError("Возвращена старая коллекция вместо неопубликованного индекса.")
    first = admin.reprocess(revision, process)
    objects = admin.registry.artifacts(revision, first)
    assert {item.kind for item in objects} == {"artifact", "extracted", "ocr", "corrected", "structure", "quality"}
    for item in objects:
        assert item.size > 0
        with admin._open(item) as stream:
            assert sha256(stream.read()).hexdigest() == item.sha256
    first_generation = reindex(chroma_client, vector, revision, embed)
    second_generation = reindex(chroma_client, vector, revision, embed)
    assert first_generation != second_generation
    assert vector.registry.published(revision) == second_generation
    assert vector.registry.published(other) is None
    try:
        reindex(chroma_client, vector, revision, lambda texts: [])
    except ValueError as error:
        assert "набор векторов" in str(error)
    else:
        raise AssertionError("Сбой эмбеддингов не обнаружен.")
    assert vector.registry.published(revision) == second_generation
    second = admin.reprocess(revision, process)
    assert second != first
    final = reindex(chroma_client, vector, revision, embed)
    collection = published_collection(chroma_client, vector, revision)
    record = collection.get(include=["documents", "metadatas"])
    assert record["documents"] == [None]
    chunk = sha256(b"one").hexdigest()
    assert record["ids"] == [chunk]
    assert record["metadatas"] == [
        {
            "generation_id": final,
            "revision_id": revision,
            "document_id": document.document_id,
            "section_id": chunk,
            "chunk_id": chunk,
            "page_start": 1,
            "page_end": 1,
            "result_id": second,
        }
    ]
    assert collection.query(query_embeddings=[[1.0, 0.5]], n_results=1)["ids"] == [[chunk]]
    assert legacy.get()["ids"] == ["old"]
    assert vector.registry.published(revision.upper()) == final

    def outdated(texts: list[str]) -> list[list[float]]:
        """Фиксирует новую обработку после начала индексации предыдущего результата."""
        admin.reprocess(revision, process)
        return embed(texts)

    before = chroma_client.count_collections()
    try:
        reindex(chroma_client, vector, revision, outdated)
    except StaleGenerationError:
        pass
    else:
        raise AssertionError("Опубликован устаревший результат.")
    assert chroma_client.count_collections() == before
    assert vector.registry.published(revision) == final
    finish = vector.registry.finish_index

    def lose_reply(generation: str, success: bool) -> None:
        """Имитирует потерю ответа непосредственно после успешной фиксации в PostgreSQL."""
        finish(generation, success)
        raise ConnectionError("Ответ потерян")

    with patch.object(vector.registry, "finish_index", side_effect=lose_reply):
        try:
            reindex(chroma_client, vector, revision, embed)
        except ConnectionError:
            pass
        else:
            raise AssertionError("Потеря ответа не передана вызывающему коду.")
    assert vector.registry.published(revision) != final
    final = vector.registry.published(revision)
    assert published_collection(chroma_client, vector, revision).count() == 1
    large = BytesIO()
    blocks = (Block(block_id=str(i), reading_order=i, page_number=1, raw_text="блок") for i in range(33))
    write_artifact(large, BytesIO(original), document, blocks, result)
    large.seek(0)
    admin.save(revision, large)
    before = chroma_client.count_collections()
    try:
        reindex(chroma_client, vector, revision, lambda batch: [[1.0, 0.5]] * 32 if len(batch) == 32 else [])
    except ValueError as error:
        assert "набор векторов" in str(error)
    else:
        raise AssertionError("Опубликована только первая партия.")
    assert chroma_client.count_collections() == before
    assert vector.registry.published(revision) == final
    with admin.original(revision) as stored:
        assert stored.read() == original
    server_encryption = DocumentStore(admin.registry, minio_client, bucket)
    separate = str(uuid4())
    server_encryption.register(document.model_copy(update={"document_id": str(uuid4())}), separate, BytesIO(original))
    with server_encryption.original(separate) as stored:
        assert stored.read() == original

    import json
    from src.admin.document_processing.contracts import Cell, Table

    grid = Table(
        rows=2,
        columns=1,
        cells=(Cell(row=0, column=0, text="Тариф, руб.", header=True), Cell(row=1, column=0, text="120¹")),
    )
    rows = [
        Block(
            block_id="grid",
            reading_order=0,
            page_number=1,
            raw_text="Тариф, руб.\n120¹",
            block_type="table",
            table=grid,
        ),
        Block(block_id="note", reading_order=1, page_number=1, raw_text="¹ За месяц", block_type="footnote"),
    ]
    data = BytesIO()
    write_artifact(data, BytesIO(original), document, rows, result)
    data.seek(0)
    structured = admin.save(revision, data)
    artifact = next(a for a in admin.registry.artifacts(revision, structured) if a.kind == "structure")
    with admin._open(artifact) as stream:
        record = json.loads(stream.readline())
    assert record["related"] == ["note"] and "| 120¹ |" in record["markdown"]
    assert record["table"]["cells"][1]["text"] == "120¹"
    assert record["search"] == "Тариф, руб.: 120¹\n¹ За месяц"

    def verify_context(texts: list[str]) -> list[list[float]]:
        assert texts == [record["search"], "¹ За месяц"]
        return [[1.0, 0.5], [0.5, 1.0]]

    reindex(chroma_client, vector, revision, verify_context)
    assert published_collection(chroma_client, vector, revision).count() == 2

    passage = (
        "Федеральный закон от 07.08.2001 № 115-ФЗ\n"
        "Статья 7. Цифровой рубль.\n"
        "1. Условие открытия кошелька.\n"
        "1) Идентификация обязательна согласно приложению 1.\n"
        "Исключение для тестовых кошельков.\n"
        "Приложение 1. Порядок проверки.\n"
        "Вступает в силу с 01.01.2002."
    )
    data = BytesIO()
    body = Block(block_id="act", page_number=1, reading_order=0, raw_text=passage)
    write_artifact(data, BytesIO(original), document, [body], result)
    data.seek(0)
    admin.save(revision, data)
    generation = reindex(chroma_client, vector, revision, lambda texts: [[1.0, 0.5] for _ in texts])
    assert published_collection(chroma_client, vector, revision).count() == 7
    day = date(2025, 1, 1)
    hit = search(admin_connection, key, "Идентификация", day)[0]
    assert hit.generation_id == generation
    with patch.dict(os.environ, CHROMA_AUTH_TOKEN=token_bytes(32).hex()), patch.object(
        semantic, "embed_query", return_value=[1.0, 0.5]
    ):
        allowed = generations(admin_connection, day, "digital_ruble")
        assert generation in allowed
        candidates = semantic.nearest("Как установить личность?", "digital_ruble", allowed)
        assert (generation, hit.position) in candidates
        assert all(gen == generation for gen, _ in candidates)
        assert not semantic.nearest("Как установить личность?", "tax", allowed)
        result = hybrid.search(admin_connection, key, "Как установить личность?", day, "digital_ruble", "test")
        assert not result.unavailable and result.hits
        assert all(item.generation_id == generation for item in result.hits)
    source = read(admin_connection, key, revision, generation, day, hit.position)
    assert all(token in source for token in ("Условие открытия", "Исключение", "Порядок проверки", generation))
    with admin_connection, admin_connection.cursor() as cursor:
        cursor.execute("SELECT count(*) FROM document_registry.source_categories WHERE generation_id=%s", (generation,))
        assert cursor.fetchone()[0] >= 2
        cursor.execute(
            "SELECT count(*) FROM document_registry.artifacts WHERE revision_id=%s AND kind='original'", (revision,)
        )
        assert cursor.fetchone()[0] == 1
