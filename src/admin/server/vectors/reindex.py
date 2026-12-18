"""Строит из сохранённых блоков отдельное поколение Chroma без доступа к старому корпусу."""

from collections.abc import Callable
from hashlib import sha256
import logging
from math import isfinite
from tempfile import TemporaryFile
from uuid import UUID

from chromadb.api import ClientAPI
from chromadb.api.models.Collection import Collection

from src.admin.document_processing import Block

if __package__:
    from ..core.semantic import INDEX
    from ..core.legal import stage_stream
    from ..core.document_store import DocumentStore
    from ..core.registry import StaleGenerationError
else:
    from core.semantic import INDEX
    from core.legal import stage_stream
    from core.document_store import DocumentStore
    from core.registry import StaleGenerationError


def collection_name(generation: str) -> str:
    """Изолирует каждое поколение и его размерность от коллекций knowledge-*."""
    return f"registry-{UUID(generation)}"


def published_collection(client: ClientAPI, store: DocumentStore, revision_id: str) -> Collection:
    """Открывает только подтверждённую в PostgreSQL коллекцию данной редакции."""
    generation = store.registry.published(revision_id)
    if generation is None:
        raise ValueError("У редакции нет опубликованного индекса.")
    return client.get_collection(name=collection_name(generation), embedding_function=None)


def reindex(
    client: ClientAPI,
    store: DocumentStore,
    revision_id: str,
    embed: Callable[[list[str]], list[list[float]]],
) -> str:
    """Проверяет запись партий в Chroma и публикует только полностью построенное поколение."""
    registry = store.registry
    revision = registry.original(revision_id)
    superseded = registry.published(revision_id)
    generation, result_id = registry.start_index(revision_id)
    name = collection_name(generation)
    created = False
    shared = None
    try:
        texts: list[str] = []
        metadata: list[dict[str, str | int]] = []
        count = 0
        previous_search = None

        def flush() -> None:
            """Сверяет идентификаторы и метаданные записанной партии, не передавая текст в Chroma."""
            nonlocal count, previous_search
            if not texts:
                return
            vectors = embed(texts)
            if len(vectors) != len(metadata) or any(not v or not all(map(isfinite, v)) for v in vectors):
                raise ValueError("Получен неполный или некорректный набор векторов.")
            ids = [str(item["chunk_id"]) for item in metadata]
            collection.add(ids=ids, embeddings=vectors, metadatas=metadata)
            saved = collection.get(ids=ids, include=["metadatas"])
            actual = dict(zip(saved["ids"], saved["metadatas"] or [], strict=True))
            if actual != dict(zip(ids, metadata, strict=True)):
                raise ValueError("Chroma не подтвердила запись фрагментов.")
            # Серии одинаковых узлов вытесняют соседей в HNSW. Сжимаем только
            # последовательные повторы справочного текста в одной структуре.
            # В правовых актах разные позиции могут иметь разные сроки действия.
            addresses = []
            selected = []
            for i, vector in enumerate(vectors):
                chunk = chunks[count + i]
                block = chunk.block
                identity = (chunk.search, chunk.path, block.page_number, block.parent_id, block.block_type)
                if informational and identity == previous_search:
                    continue
                previous_search = identity
                addresses.append(dict(filters, generation_id=generation, position=count + i))
                selected.append(vector)
            count += len(ids)
            metadata.clear()
            texts.clear()
            if not addresses:
                return
            keys = [f"{generation}:{item['position']}" for item in addresses]
            shared.add(ids=keys, embeddings=selected, metadatas=addresses)
            response = shared.get(ids=keys, include=["metadatas"])
            checked = dict(zip(response["ids"], response["metadatas"], strict=True))
            if checked != dict(zip(keys, addresses, strict=True)):
                raise ValueError("Общий индекс не подтвердил запись фрагментов.")

        def collect(block: Block, text: str, chunk_id: str) -> None:
            """Включает в открытые фильтры только служебные идентификаторы и номера страниц."""
            item: dict[str, str | int] = {
                "document_id": revision.document_id,
                "revision_id": revision.revision_id,
                "result_id": result_id,
                "generation_id": generation,
                "section_id": sha256((block.parent_id or block.block_id).encode()).hexdigest(),
                "chunk_id": chunk_id,
            }
            if block.page_number is not None:
                item.update(page_start=block.page_number, page_end=block.page_number)
            metadata.append(item)
            texts.append(text)
            if len(texts) == 32:
                flush()

        with TemporaryFile() as blocks:

            def spool(block: Block) -> None:
                """Сохраняет порядок исходных блоков временного результата."""
                blocks.write(block.model_dump_json().encode() + b"\n")

            store.read(revision_id, result_id, spool)
            chunks = stage_stream(registry, generation, blocks)
            with registry.db, registry.db.cursor() as cur:
                cur.execute(
                    "SELECT informational FROM document_registry.source_profiles WHERE generation_id=%s", (generation,)
                )
                informational = cur.fetchone()[0]
                cur.execute(
                    """SELECT code FROM document_registry.source_categories
                       JOIN document_registry.categories USING(category_id) WHERE generation_id=%s""",
                    (generation,),
                )
                filters = {"category_" + code: True for (code,) in cur}
            shared = client.get_or_create_collection(
                name=INDEX, embedding_function=None, metadata={"hnsw:space": "cosine"}
            )
            collection = client.create_collection(name=name, embedding_function=None)
            created = True
            previous = None
            for position, chunk in enumerate(chunks):
                block_id = chunk.block.block_id
                # Первому фрагменту оставляет прежний идентификатор блока.
                key = block_id.encode() if previous != block_id else b"\xff" + str(position).encode()
                collect(chunk.block, chunk.search, sha256(key).hexdigest())
                previous = block_id
        flush()
        if not count or collection.count() != count:
            raise ValueError("Неполное или пустое поколение индекса.")
    except Exception:
        registry.finish_index(generation, success=False)
        if shared is not None:
            shared.delete(where={"generation_id": generation})
        if created:
            client.delete_collection(name=name)
        raise
    # Сохраняет коллекцию при потере ответа БД после возможного COMMIT.
    try:
        registry.finish_index(generation, success=True)
    except StaleGenerationError:
        shared.delete(where={"generation_id": generation})
        client.delete_collection(name=name)
        raise
    if superseded:
        # Публикация уже зафиксирована. Неудачная очистка не меняет её состояние.
        try:
            shared.delete(where={"generation_id": superseded})
        except Exception:
            logging.getLogger(__name__).warning("Не очищено прежнее поколение общего векторного индекса.")
    return generation
