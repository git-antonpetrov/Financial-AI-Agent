"""Проверяет управление реестром через локальный API."""

from unittest.mock import Mock
from uuid import uuid4

from fastapi.testclient import TestClient


def test_registry_ipc(monkeypatch):
    """Проверяет общий лимит, оригинал, закрытые команды и отказ в доступе через локальный API."""
    import requests

    from src.admin.client.backend.app import create_app
    from src.admin.client.backend.remote import documents

    secret = str(uuid4())
    remote = Mock()
    remote.public_identity.return_value = (1, True, "admin", "admin")
    monkeypatch.setattr(documents, "document_request", remote.document_request)
    api_client = TestClient(create_app(secret, remote_client=remote))
    path = "/api/local/documents/processing-limit"
    assert api_client.get(path).status_code == 403
    api_client.headers.update({"X-Local-Secret": secret})
    for limit in (0, -1, 1.5, True, "2"):
        assert api_client.post(path, json={"limit": limit}).status_code == 422
    remote.document_request.assert_not_called()
    remote.document_request.return_value.json.return_value = {"limit": 3}
    assert api_client.post(path, json={"limit": 3}).json()["limits"]["server"]["value"] == 3
    remote.document_request.assert_called_once_with(remote, "PUT", "/api/documents/processing-limit", json={"limit": 3})
    assert api_client.get(path).json()["limits"]["server"]["value"] == 3
    revision = uuid4()
    item = f"/api/local/documents/registry/{revision}"
    remote.document_request.return_value.iter_content.return_value = iter([b"doc", b"ument"])
    assert api_client.get(item + "/original").content == b"document"
    remote.document_request.return_value.close.assert_called_once()
    remote.document_request.reset_mock()
    assert api_client.post(item + "/delete").status_code == 404
    remote.document_request.assert_not_called()
    denied = requests.Response()
    denied.status_code = 403
    remote.document_request.side_effect = requests.HTTPError("private", response=denied)
    response = api_client.post(item + "/reindex")
    assert response.status_code == 403 and "private" not in response.text
