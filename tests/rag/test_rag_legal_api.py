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
