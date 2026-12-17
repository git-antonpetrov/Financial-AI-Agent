"""Строит из сохранённых блоков отдельное поколение Chroma без доступа к старому корпусу."""

from collections.abc import Callable
from hashlib import sha256
from math import isfinite
from tempfile import TemporaryFile
from uuid import UUID

from chromadb.api import ClientAPI
from chromadb.api.models.Collection import Collection

from src.document_processing import Block

if __package__:
    from ..core.legal import stage_stream
    from ..core.document_store import DocumentStore
    from ..core.registry import StaleGenerationError
else:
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
    generation, result_id = registry.start_index(revision_id)
    name = collection_name(generation)
    created = False
    try:
        texts: list[str] = []
        metadata: list[dict[str, str | int]] = []
        count = 0

        def flush() -> None:
            """Сверяет идентификаторы и метаданные записанной партии, не передавая текст в Chroma."""
            nonlocal count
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
            count += len(ids)
            metadata.clear()
            texts.clear()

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
                blocks.write(block.model_dump_json().encode() + b"\n")

            store.read(revision_id, result_id, spool)
            chunks = stage_stream(registry, generation, blocks)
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
        if created:
            client.delete_collection(name=name)
        raise
    # Сохраняет коллекцию при потере ответа БД после возможного COMMIT.
    try:
        registry.finish_index(generation, success=True)
    except StaleGenerationError:
        client.delete_collection(name=name)
        raise
    return generation
