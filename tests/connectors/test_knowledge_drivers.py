"""Проверяет исполнение двух драйверов без обращений к внешней сети."""

import base64
from datetime import UTC, datetime, timedelta
import hashlib
import json
from pathlib import Path
import ssl
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import httpx
import pytest

from scripts.security.build_knowledge_catalog import declarations
from src.common.wire.connector import canonical_json
from src.connectors.api import knowledge, rag_driver, web_driver
from tests.admin_server.test_admin_rag_search import _authorized_headers, rag_system  # noqa: F401


def _transport(monkeypatch, module, handle):
    """Подменяет только сетевой транспорт, сохраняя потоковое чтение ответа."""
    client = httpx.Client

    def offline(**options):
        assert not options["follow_redirects"] and not options["trust_env"]
        return client(transport=httpx.MockTransport(handle), **options)

    monkeypatch.setattr(module, "httpx", SimpleNamespace(Client=offline))


def test_driver_revalidates_catalog(tmp_path: Path) -> None:
    """Отсекает чужого владельца и отозванный снимок до обращения к источнику."""
    key = Ed25519PrivateKey.generate()
    public = base64.b64encode(key.public_key().public_bytes_raw()).decode()
    path = tmp_path / "catalog.json"
    catalog = dict(kind="api", revision=1, protocol=1, expires_at=int(time.time()) + 120, tools=declarations("owner"))
    raw = canonical_json(catalog)
    signature = base64.b64encode(key.sign(raw)).decode()
    path.write_bytes(canonical_json(dict(catalog=catalog, signature=signature)))
    driver = Mock()
    driver.execute.return_value = {"status": "empty", "hits": []}
    client = TestClient(knowledge.create_app("rag", public, path, driver))
    assert client.get("/health").json() == {"kind": "rag", "status": "ok"}
    command = dict(
        tool_id="knowledge.search", provider_id="rag", connection_id="rag", operation_id="call",
        digest=hashlib.sha256(raw).hexdigest(), arguments={"query": "условия"}, client_id="owner", confirmed=False,
    )
    assert client.post("/v1/execute", json=command).status_code == 200
    assert client.post("/v1/execute", json=dict(command, client_id="other")).status_code == 403
    catalog.update(revision=2, tools=[])
    signature = base64.b64encode(key.sign(canonical_json(catalog))).decode()
    path.write_bytes(canonical_json(dict(catalog=catalog, signature=signature)))
    assert client.post("/v1/execute", json=command).status_code == 403
    driver.execute.assert_called_once_with("rag_search", command["arguments"])


def test_driver_signed_exchange(rag_system, monkeypatch):  # noqa: F811
    """Связывает поиск, чтение и квитанцию с реальным API и повторно проверяет источник."""
    client, _, _, cert, reader, public, _ = rag_system
    revision, generation = str(uuid4()), str(uuid4())
    item = SimpleNamespace(revision_id=revision, generation_id=generation, position=3, alias="law", text="deposit")
    registry = AsyncMock(side_effect=[[item], "deposit", "deposit"])
    monkeypatch.setattr("src.admin.servers.rag.api.routers.rag_search._registry", registry)
    now = datetime.now(UTC)
    signer = SimpleNamespace(
        public_key=lambda: public,
        not_valid_before_utc=now - timedelta(days=1),
        not_valid_after_utc=now + timedelta(days=1),
    )
    origin = "https://admin-server.internal"
    driver = rag_driver.RagDriver(origin, ssl.create_default_context(), reader, signer)
    corrupt = False

    def proxy(request):
        path = request.url.path
        headers, _ = _authorized_headers(cert, reader, request.method, path, request.content)
        forwarded = httpx.Headers(headers)
        forwarded.update(request.headers)
        reply = client.request(request.method, path, content=request.content, headers=forwarded)
        assert reply.status_code == 200
        data = reply.content + (b" " if corrupt else b"")
        return httpx.Response(200, headers=reply.headers, stream=httpx.ByteStream(data))

    _transport(monkeypatch, rag_driver, proxy)
    hit, = driver.execute("rag_search", {"query": "deposit"})["hits"]
    source = hit["source_url"]
    assert source.endswith(f"/{revision}/{generation}.3.current")
    assert driver.execute("rag_read", {"source_url": source})["hits"][0]["snippet"] == "deposit"
    with pytest.raises(ValueError):
        driver.execute("rag_read", {"source_url": source.replace(origin, "https://other.test")})
    corrupt = True
    with pytest.raises(InvalidSignature):
        driver.execute("rag_read", {"source_url": source})


def test_hybrid_and_pagination(monkeypatch):
    """Отклоняет другой день и разделяет длинную выдержку по символам без пропусков."""
    doc, gen = str(uuid4()), str(uuid4())
    version = gen + ".2.2026-01-01"
    path = f"/api/v1/rag/sources/{doc}/{version}"
    hit = dict(document_id=doc, title="Норма", snippet="Текст", version=version, source_url=path)
    origin = "https://admin-server.internal"
    driver = object.__new__(rag_driver.RagDriver)
    driver.origin = origin

    def exchange(url, body=None):
        if body is not None:
            return json.dumps({"hits": [hit], "status": "partial", "unavailable": ["semantic"]}).encode()
        assert url in {path, path.replace(".2.", ".2.33.")}
        return ("а" * 8192 + "б").encode()

    monkeypatch.setattr(driver, "_request", exchange)
    args = {"query": "Норма", "as_of": "2026-01-01"}
    assert driver.execute("rag_search", args)["status"] == "partial"
    with pytest.raises(ValueError):
        driver.execute("rag_search", dict(args, as_of="2025-01-01"))
    read = {"source_url": origin + path}
    for invalid in (f"{doc}/{gen}.current", "1/" + "a" * 64):
        with pytest.raises(ValueError):
            driver.execute("rag_read", {"source_url": origin + "/api/v1/rag/sources/" + invalid})
    shifted = driver.execute("rag_read", {"document_id": doc, "version": version, "offset": 33})["hits"][0]
    assert shifted["source_url"].endswith(f"/{gen}.2.33.2026-01-01")
    assert driver.execute("rag_read", {"source_url": shifted["source_url"]})["hits"][0] == shifted
    page = driver.execute("rag_read", read)
    assert page["next_offset"] == 8192
    assert driver.execute("rag_read", dict(read, offset=page["next_offset"]))["hits"][0]["snippet"] == "б"


def test_web_search_and_extract(monkeypatch):
    """Извлекает только запрошенную страницу, не включает ключ и лишние поля в ответ."""
    url = "https://example.org/page"
    calls = []

    def handle(request):
        assert request.headers["authorization"] == "Bearer fixture"
        assert request.url.host == "api.tavily.com"
        calls.append(request.url.path)
        result = {"url": url, "title": "Title", "content": "Excerpt", "raw_content": "Page", "other": "ignored"}
        data = json.dumps({"results": [result]}).encode()
        return httpx.Response(200, headers={"Content-Type": "application/json"}, stream=httpx.ByteStream(data))

    _transport(monkeypatch, web_driver, handle)
    driver = web_driver.WebDriver("fixture")
    hit, = driver.execute("web_search", {"query": "Новости"})["hits"]
    assert hit == {"source_url": url, "title": "Title", "snippet": "Excerpt"}
    assert driver.execute("web_extract", {"url": url})["hits"][0]["snippet"] == "Page"
    with pytest.raises(ValueError):
        driver.execute("web_extract", {"url": url + "/other"})
    with pytest.raises(ValueError):
        driver.execute("web_extract", {"url": "http://example.org"})
    assert calls == ["/search", "/extract", "/extract"]
