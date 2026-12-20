"""Строит общий индекс публичных векторов и возвращает непроверенные адреса PostgreSQL."""

import asyncio
import json
from hashlib import sha256
from heapq import nsmallest
from math import isfinite
import os
from uuid import UUID

import httpx

from src.admin.servers.rag.engine.rerank import rerank as rerank

_MODEL = os.getenv("EMBEDDING_MODEL_NAME", "vertex_ai/gemini-embedding-2")
INDEX = "public-rag-v1-" + sha256(_MODEL.encode()).hexdigest()[:32]
_CANDIDATES = 96
_MAX_DISTANCE = 0.5


_DEADLINE = 5.0


def client() -> httpx.AsyncClient:
    """Ограничивает время соединения с Chroma и исключает перенаправление токена."""
    token = os.environ.get("CHROMA_AUTH_TOKEN")
    if not token:
        raise RuntimeError("Не настроен доступ к векторному индексу.")
    return httpx.AsyncClient(
        base_url=httpx.URL(
            scheme="http",
            host=os.getenv("CHROMA_HOST", "chromadb"),
            port=int(os.getenv("CHROMA_PORT", "8000")),
            path="/api/v2/tenants/default_tenant/databases/default_database/collections/",
        ),
        headers={"Authorization": "Bearer " + token, "Accept-Encoding": "identity"},
        timeout=httpx.Timeout(3.0, connect=1.0),
        trust_env=False,
        follow_redirects=False,
    )


async def _request(http: httpx.AsyncClient, path: str, payload: dict | None = None) -> dict:
    """Читает только ограниченный несжатый JSON внутреннего API Chroma v2."""
    async with http.stream("GET" if payload is None else "POST", path, json=payload) as response:
        response.raise_for_status()
        if response.headers.get("content-encoding", "identity") != "identity":
            raise ValueError("Неожиданное сжатие ответа Chroma.")
        body = bytearray()
        async for chunk in response.aiter_bytes():
            if len(body) + len(chunk) > 1024 * 1024:
                raise ValueError("Превышен размер ответа Chroma.")
            body.extend(chunk)
        return json.loads(body)


def embed_query(query: str) -> list[float]:
    """Вычисляет вектор вопроса по контракту индексатора с ограничением ожидания."""
    if not os.getenv("VERTEX_PROJECT"):
        raise RuntimeError("Не настроен проект для вычисления эмбеддингов.")
    from src.common.llm.client import LLMClient

    model = LLMClient(max_retries=0, timeout=5.0)
    (vector,) = model.get_embeddings_batch(model=_MODEL, texts=[query])
    if not vector or not all(map(isfinite, vector)):
        raise ValueError("Некорректный вектор вопроса.")
    return vector


def nearest(query: str, category: str | None, generations: list[str]) -> list[tuple[str, int]]:
    """Ищет среди разрешённых публикаций, ограничивая размер фильтра и памяти одним пакетом."""
    if not generations:
        return []
    vector = embed_query(query)
    return asyncio.run(_query(vector, category, generations))


async def _query(vector: list[float], category: str | None, generations: list[str]) -> list[tuple[str, int]]:
    """Завершает все запросы одного поиска по общему таймеру, освобождая слот пула."""
    addresses = []
    async with asyncio.timeout(_DEADLINE), client() as http:
        collection = UUID((await _request(http, INDEX))["id"])
        for offset in range(0, len(generations), 500):
            batch = generations[offset : offset + 500]
            scope = {"generation_id": {"$in": batch}}
            result = await _request(
                http,
                f"{collection}/query",
                {
                    "query_embeddings": [vector],
                    "n_results": _CANDIDATES,
                    "where": {"$and": [scope, {"category_" + category: True}]} if category else scope,
                    "include": ["metadatas", "distances"],
                },
            )
            for item, distance in zip(result["metadatas"][0], result["distances"][0], strict=True):
                if not isfinite(distance):
                    raise ValueError("Не определено расстояние между векторами.")
                if distance > _MAX_DISTANCE:
                    continue
                generation, position = str(UUID(item["generation_id"])), item["position"]
                if generation not in batch or type(position) is not int or not 0 <= position < 2**31:
                    raise ValueError("Некорректный адрес фрагмента.")
                addresses.append((distance, generation, position))
            addresses = nsmallest(_CANDIDATES, addresses)
    return [(gen, pos) for _, gen, pos in addresses]
