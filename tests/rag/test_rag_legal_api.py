"""Проверяет подписанный маршрут поиска на дату и повторную проверку редакции."""

from datetime import date
from importlib import import_module
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

from src.connectors.api.rag_driver import _source_path
from tests.admin_server.test_admin_rag_search import _SEARCH, _authorized_headers, _verify_receipt, rag_system  # noqa: F401


def test_signed_edition(rag_system, monkeypatch):  # noqa: F811
    """Проверяет идентификаторы источника, дату и закрытие отозванной ссылки."""
    client, _, _, cert, key, signer, _ = rag_system
    revision, generation = str(uuid4()), str(uuid4())
    item = SimpleNamespace(revision_id=revision, generation_id=generation, position=17, alias="law", text="deposit")
    registry = AsyncMock(side_effect=[[item], "deposit", None])
    monkeypatch.setattr(import_module("src.admin.servers.rag.api.routers.rag_search"), "_registry", registry)
    day = date(2026, 1, 1)
    body = json.dumps({"query": "deposit", "as_of": day.isoformat()}).encode()
    headers, canonical = _authorized_headers(cert, key, "POST", _SEARCH, body)
    response = client.post(_SEARCH, content=body, headers=headers)
    assert response.status_code == 200
    _verify_receipt(signer, response, headers, canonical)
    (hit,) = response.json()["hits"]
    path = hit["source_url"]
    assert path == _source_path(hit["document_id"], hit["version"])
    assert path.endswith(f"/{revision}/{generation}.17.{day}")
    for code in (200, 404):
        headers, canonical = _authorized_headers(cert, key, "GET", path, b"")
        response = client.get(path, headers=headers)
        assert response.status_code == code
        if code == 200:
            _verify_receipt(signer, response, headers, canonical)
            assert response.text == "deposit"
        assert registry.await_args.kwargs == dict(revision=revision, generation=generation, position=17)
    assert all(call.args[1] == day for call in registry.await_args_list)


def test_related_request_accepts_four_part_version(rag_system, monkeypatch):  # noqa: F811
    """Поддерживает 4-компонентную версию gen.pos.offset.when в RelatedRequest."""
    client, _, _, cert, key, signer, _ = rag_system
    revision, generation = str(uuid4()), str(uuid4())
    item = SimpleNamespace(revision_id=revision, generation_id=generation, position=5, alias="law", text="history")
    registry = AsyncMock(return_value=[(item, "2026-01-01")])
    monkeypatch.setattr(import_module("src.admin.servers.rag.api.routers.rag_search"), "_registry", registry)
    source = f"/api/v1/rag/sources/{revision}/{generation}.5.100.2026-01-01"
    body = json.dumps({"operation": "rag_history", "source": source}).encode()
    headers, canonical = _authorized_headers(cert, key, "POST", _SEARCH, body)
    response = client.post(_SEARCH, content=body, headers=headers)
    assert response.status_code == 200
    _verify_receipt(signer, response, headers, canonical)
    assert registry.await_args.kwargs == dict(
        revision=revision, generation=generation, position=5, operation="rag_history"
    )
    assert registry.await_args.args[1] == date(2026, 1, 1)


def test_runtime_report_returns_503_when_redis_missing(rag_system, monkeypatch):  # noqa: F811
    """Возвращает 503 вместо 500 AttributeError, если redis не подключён."""
    from src.common.wire.rag import REPORT_PATH

    client, _, _, cert, key, _, _ = rag_system
    api = import_module("src.admin.servers.rag.api.routers.rag_search")
    monkeypatch.setattr(api, "_verified_request", AsyncMock(return_value=("n" * 43, b"canonical")))
    previous_redis = client.app.state.redis
    client.app.state.redis = None
    try:
        body = json.dumps(
            {
                "started_at": "2026-01-01T00:00:00Z",
                "healthy": True,
                "authorized_api": True,
                "active_dialogs": 0,
                "running": 0,
                "queued": 0,
                "processed": 0,
                "errors": 0,
                "average_ms": None,
                "subgraphs": [],
            }
        ).encode()
        headers, _ = _authorized_headers(cert, key, "POST", REPORT_PATH, body)
        response = client.post(REPORT_PATH, content=body, headers=headers)
        assert response.status_code == 503
    finally:
        client.app.state.redis = previous_redis
