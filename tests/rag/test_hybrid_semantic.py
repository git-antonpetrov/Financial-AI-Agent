"""Проверяет векторное чтение через Chroma без сетевого вызова Gemini."""

import asyncio
from datetime import date
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock
from uuid import uuid4

import chromadb
import httpx
import pytest

from src.admin.servers.rag.engine import hybrid, semantic
from src.admin.servers.shared.legal import validity as legal


def local_chroma(module, db):
    """Передаёт команды HTTP v2 в локальную Chroma с теми же фильтрами и векторами."""
    collection = db.get_collection(module.INDEX, embedding_function=None)

    def respond(request):
        """Сверяет идентификатор коллекции и выполняет реальный поиск соседей."""
        if request.method == "GET":
            assert request.url.path == "/" + module.INDEX
            return httpx.Response(200, json={"id": str(collection.id)})
        assert request.url.path == f"/{collection.id}/query"
        result = collection.query(**json.loads(request.content))
        return httpx.Response(200, json={k: result[k] for k in ("metadatas", "distances")})

    return httpx.AsyncClient(base_url="http://chroma", transport=httpx.MockTransport(respond))


def test_chroma_deadline_releases_slots(monkeypatch):
    """Четыре зависших обращения не блокируют пятый поиск после восстановления Chroma."""
    gen = str(uuid4())
    db = MagicMock()
    db.cursor.return_value.__enter__.return_value.fetchone.return_value = (uuid4(),)
    monkeypatch.setattr(legal, "generations", lambda *args: [gen])
    monkeypatch.setattr(semantic, "embed_query", lambda query: [1.0])
    monkeypatch.setattr(semantic, "_DEADLINE", 0.05)
    attempts = 0

    async def respond(request):
        """Имитирует зависание чтения описания коллекции и самих соседей."""
        nonlocal attempts
        if request.method == "GET":
            attempts += 1
            if attempts <= 2:
                await asyncio.Event().wait()
            return httpx.Response(200, json={"id": str(uuid4())})
        if attempts <= 4:
            await asyncio.Event().wait()
        return httpx.Response(200, json={"metadatas": [[{"generation_id": gen, "position": 1}]], "distances": [[0.0]]})

    monkeypatch.setattr(
        semantic, "client", lambda: httpx.AsyncClient(base_url="http://chroma", transport=httpx.MockTransport(respond))
    )
    args = db, b"test", "вклад", date(2026, 1, 1), None, "reader"
    for _ in range(4):
        with pytest.raises(TimeoutError):
            hybrid._nearest(*args)
    monkeypatch.setattr(semantic, "_DEADLINE", 2.0)
    assert hybrid._nearest(*args) == [(gen, 1)]


def test_reciprocal_rank_fusion() -> None:
    """Приоритет получает общий адрес, дубли одного канала не добавляют баллов."""
    first, shared, last = [legal.Hit("act", "rev", "gen", "Памятка", "Порядок", i) for i in range(3)]
    assert hybrid.fuse([first, first, shared], [last, shared]) == [shared, first, last]


def test_reranker_failure_rechecks_candidates(monkeypatch) -> None:
    """При отказе ранжирования сохраняет порядок RRF и повторно проверяет допуск."""
    first, shared = [legal.Hit("act", "rev", "gen", "Памятка", "Правила", i) for i in range(2)]
    monkeypatch.setattr(hybrid, "_nearest", Mock(return_value=[("gen", 1)]))
    monkeypatch.setattr(legal, "search", Mock(return_value=[first, shared]))
    checks = Mock(side_effect=[[shared], [shared]])
    monkeypatch.setattr(legal, "candidates", checks)
    monkeypatch.setattr(semantic, "rerank", Mock(side_effect=RuntimeError))
    result = hybrid.search(Mock(), b"test", "правила", date(2026, 1, 1), None, "reader")
    assert result.unavailable == ("rerank",)
    assert checks.call_args.args[4] == [("gen", 1), ("gen", 0)]
    assert result.hits == [shared]


def test_scoped_neighbours(monkeypatch) -> None:
    """Отсекает иную категорию и ортогональный вектор, сохраняет порядок близости."""
    db = chromadb.EphemeralClient()
    index = "test-" + uuid4().hex
    monkeypatch.setattr(semantic, "INDEX", index)
    monkeypatch.setattr(semantic, "client", lambda: local_chroma(semantic, db))
    embed = Mock(return_value=[1.0, 0.0])
    monkeypatch.setattr(semantic, "embed_query", embed)
    generation = str(uuid4())
    collection = db.create_collection(index, embedding_function=None, metadata={"hnsw:space": "cosine"})
    try:
        collection.add(
            ids=["1", "2", "3", "4"],
            embeddings=[[0.0, 1.0], [0.9, 0.1], [1.0, 0.0], [1.0, 0.0]],
            metadatas=[dict(generation_id=generation, position=i, category_tax=i != 3) for i in range(4)],
        )
        query = "Как вернуть переплату?"
        assert not semantic.nearest(query, None, [])
        assert semantic.nearest(query, "tax", [generation]) == [(generation, 2), (generation, 1)]
        embed.assert_called_once_with(query)
        assert not semantic.nearest(query, "banks", [generation])
        assert not semantic.nearest(query, None, [str(uuid4())])
        assert len(semantic.nearest(query, None, [str(uuid4()) for _ in range(500)] + [generation])) == 3
    finally:
        db.delete_collection(index)


def test_query_model(monkeypatch) -> None:
    """Проверяет имя модели и отказ при нечисловом результате внешнего сервиса."""
    from src.common.llm import client

    monkeypatch.setenv("VERTEX_PROJECT", "test")
    mock = Mock(return_value=[[float("nan")]])
    monkeypatch.setattr(client.LLMClient, "get_embeddings_batch", mock)
    with pytest.raises(ValueError, match="вектор"):
        semantic.embed_query("вклад")
    mock.assert_called_once_with(model=semantic._MODEL, texts=["вклад"])


def test_russian_reranking() -> None:
    """Сопоставляет формы слов, сохраняя порядок при отсутствии пересечений."""
    hits = [SimpleNamespace(text="Проценты по вкладу"), SimpleNamespace(text="Проценты по кредитам")]
    assert semantic.rerank("Ставка кредита", hits) == hits[::-1]
    assert semantic.rerank("Оплата", hits) == hits
