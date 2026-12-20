"""Объединяет кандидатов двух независимых индексов общего корпуса."""

from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date
import hmac
import os
from threading import BoundedSemaphore, Lock
from time import monotonic

from psycopg2.extensions import connection

from src.admin.servers.rag.engine import semantic
from src.admin.servers.shared.legal import validity as legal

_CACHE_LIMIT = 128
_TTL_SECONDS = 30
_CACHE: OrderedDict[tuple, tuple[float, list[tuple[str, int]]]] = OrderedDict()
_LOCK = Lock()
_SLOTS = BoundedSemaphore(4)
_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="rag-semantic")


@dataclass(frozen=True)
class Result:
    """Отличает отсутствие документов от недоступности части поиска."""

    hits: list[legal.Hit]
    unavailable: tuple[str, ...]


def _nearest(
    db: connection, key: bytes, query: str, day: date, category: str | None, principal: str
) -> list[tuple[str, int]]:
    """Кеширует только идентификаторы. Права и применимость определяются заново при каждом запросе."""
    with db, db.cursor() as cur:
        cur.execute("SELECT epoch FROM document_registry.search_epoch")
        epoch = cur.fetchone()[0]
    digest = hmac.digest(key, b"query:" + query.encode(), "sha256")
    token = epoch, day, principal, category, digest, os.getenv("EMBEDDING_MODEL_NAME")
    with _LOCK:
        cached = _CACHE.get(token)
        if cached and cached[0] > monotonic():
            _CACHE.move_to_end(token)
            return cached[1]
    generations = legal.generations(db, day, category)
    if not _SLOTS.acquire(blocking=False):
        raise TimeoutError("Канал векторного поиска занят")
    try:
        task = _POOL.submit(semantic.nearest, query, category, generations)
    except RuntimeError:
        _SLOTS.release()
        raise
    task.add_done_callback(lambda _: _SLOTS.release())
    positions = task.result(timeout=6)
    with _LOCK:
        _CACHE[token] = monotonic() + _TTL_SECONDS, positions
        if len(_CACHE) > _CACHE_LIMIT:
            _CACHE.popitem(last=False)
    return positions


def fuse(*channels: list[legal.Hit]) -> list[legal.Hit]:
    """Суммирует обратные ранги уникальных фрагментов каждого списка с константой RRF 60."""
    scores = {}
    items = {}
    for hits in channels:
        seen = set()
        for rank, hit in enumerate(hits, 1):
            identity = hit.revision_id, hit.generation_id, hit.position
            if identity not in seen:
                scores[identity] = scores.get(identity, 0) + 1 / (60 + rank)
                items[identity] = hit
                seen.add(identity)
    return [items[k] for k in sorted(scores, key=scores.get, reverse=True)]


def search(db: connection, key: bytes, query: str, day: date, category: str | None, principal: str) -> Result:
    """Проверяет кандидатов на едином снимке PostgreSQL и явно отмечает отказ каждого канала."""
    unavailable = []
    try:
        positions = _nearest(db, key, query, day, category, principal)
    except Exception:
        db.rollback()
        positions = []
        unavailable.append("semantic")
    lexical = []
    vectors = []
    # Вложенные функции чтения завершают транзакцию. Итоговый допуск повторяется после объединения.
    try:
        lexical = legal.search(db, key, query, day, category=category) or []
    except Exception:
        db.rollback()
        unavailable.append("fts")
    if positions:
        vectors = legal.candidates(db, key, query, day, positions, category=category)
    if "fts" in unavailable and "semantic" in unavailable:
        raise RuntimeError("Не удалось подтвердить выдачу")
    merged = fuse(lexical, vectors)
    try:
        ranked = semantic.rerank(query, merged[:20])
    except Exception:
        unavailable.append("rerank")
        ranked = merged
    order = [(h.generation_id, h.position) for h in ranked]
    if not order:
        return Result([], tuple(unavailable))
    valid = legal.candidates(db, key, query, day, order, category=category)
    current = {(h.generation_id, h.position): h for h in valid}
    return Result([current[k] for k in order if k in current][:5], tuple(unavailable))
