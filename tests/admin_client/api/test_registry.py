"""Проверяет управление реестром через локальный API."""

from unittest.mock import Mock
from uuid import uuid4

import pytest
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
    fragment = {"block_id": "b1", "span_start": 0, "span_end": 3, "text": "акт"}
    body = {"review_result_id": str(uuid4()), "items": [fragment]}
    confirm = item + "/confirm-review"
    remote.document_request.reset_mock()
    for invalid in ({"items": [fragment]}, {**body, "items": []},
                    {**body, "items": [{**fragment, "text": "я" * 4097}]}):
        assert api_client.post(confirm, json=invalid).status_code == 422
    remote.document_request.assert_not_called()
    remote.document_request.return_value.json.return_value = {"status": "queued"}
    assert api_client.post(confirm, json=body).json() == {"status": "queued"}
    remote.document_request.assert_called_once_with(
        remote, "POST", f"/api/documents/registry/{revision}/confirm-review", json=body
    )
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


def test_registry_filters_and_origins_pagination_proxy(monkeypatch):
    """Проксирует 6 фильтров реестра, пагинацию оснований и отклоняет неверный диапазон дат."""
    from src.admin.client.backend.app import create_app
    from src.admin.client.backend.remote import agent_requests, documents

    secret = str(uuid4())
    remote = Mock()
    remote.public_identity.return_value = (1, True, "admin", "superadmin")
    monkeypatch.setattr(documents, "document_request", remote.document_request)
    api_client = TestClient(create_app(secret, remote_client=remote), headers={"X-Local-Secret": secret})

    remote.document_request.return_value.json.return_value = {"total": 1, "items": []}
    resp = api_client.get(
        "/api/local/documents/registry",
        params={
            "limit": 10,
            "offset": 5,
            "source_type": "agent_request",
            "agent_name": "bank",
            "request_id": 42,
            "has_justification": "true",
            "uploaded_by": "admin",
            "uploaded_from": "2026-01-01T00:00:00Z",
            "uploaded_to": "2026-02-01T00:00:00Z",
        },
    )
    assert resp.status_code == 200
    remote.document_request.assert_called_once_with(
        remote,
        "GET",
        "/api/documents/registry",
        params={
            "limit": 10,
            "offset": 5,
            "source_type": "agent_request",
            "agent_name": "bank",
            "request_id": 42,
            "has_justification": "true",
            "uploaded_by": "admin",
            "uploaded_from": "2026-01-01T00:00:00+00:00",
            "uploaded_to": "2026-02-01T00:00:00+00:00",
        },
    )

    bad_range = api_client.get(
        "/api/local/documents/registry",
        params={
            "uploaded_from": "2026-02-01T00:00:00Z",
            "uploaded_to": "2026-02-01T00:00:00Z",
        },
    )
    assert bad_range.status_code == 422

    remote.document_request.reset_mock()
    revision = uuid4()
    remote.document_request.return_value.json.return_value = {"revision_id": str(revision), "origins": [], "origins_total": 0}
    card_resp = api_client.get(
        f"/api/local/documents/registry/{revision}",
        params={"origins_limit": 5, "origins_offset": 10},
    )
    assert card_resp.status_code == 200
    remote.document_request.assert_called_once_with(
        remote,
        "GET",
        f"/api/documents/registry/{revision}",
        params={"origins_limit": 5, "origins_offset": 10},
    )

    monkeypatch.setattr(
        agent_requests,
        "approve_agent_requests",
        lambda client, ids: {
            "status": "partial",
            "results": [{"request_id": ids[0], "status": "approved", "changed": True, "version": 2, "error": None}],
        },
    )
    approve_resp = api_client.post("/api/local/agent-requests/approve", json={"request_ids": [7]})
    assert approve_resp.status_code == 200
    assert approve_resp.json()["status"] == "partial"
    assert approve_resp.json()["results"][0]["request_id"] == 7


def test_document_request_allows_cancel_and_confirm_review() -> None:
    """Пропускает cancel и confirm-review через настоящий фильтр POST и отклоняет неизвестную команду."""
    from src.admin.client.backend.remote import documents

    remote = Mock()
    response = Mock()
    remote.request.return_value = response
    revision = uuid4()
    cancel_path = f"/api/documents/registry/{revision}/cancel"
    confirm_path = f"/api/documents/registry/{revision}/confirm-review"
    body = {
        "review_result_id": str(uuid4()),
        "items": [{"block_id": "b1", "span_start": 0, "span_end": 3, "text": "акт"}],
    }

    assert documents.document_request(remote, "POST", cancel_path) is response
    remote.request.assert_called_once_with("POST", cancel_path, params=None, json=None, stream=False)

    remote.request.reset_mock()
    assert documents.document_request(remote, "POST", confirm_path, json=body) is response
    remote.request.assert_called_once_with("POST", confirm_path, params=None, json=body, stream=False)

    for action in ("reprocess", "reindex"):
        remote.request.reset_mock()
        path = f"/api/documents/registry/{revision}/{action}"
        assert documents.document_request(remote, "POST", path) is response
        remote.request.assert_called_once_with("POST", path, params=None, json=None, stream=False)

    remote.request.reset_mock()
    with pytest.raises(ValueError, match="Неизвестная операция с документами"):
        documents.document_request(remote, "POST", f"/api/documents/registry/{revision}/delete")
    remote.request.assert_not_called()


def test_registry_forwards_safe_409_422_detail_and_hides_unsafe(monkeypatch) -> None:
    """Пробрасывает короткий безопасный detail для 409/422 и скрывает утечки или прочие коды."""
    import json

    import requests

    from src.admin.client.backend.app import create_app
    from src.admin.client.backend.remote import documents

    secret = str(uuid4())
    remote = Mock()
    remote.public_identity.return_value = (1, True, "admin", "operator")
    monkeypatch.setattr(documents, "document_request", remote.document_request)
    api_client = TestClient(create_app(secret, remote_client=remote), headers={"X-Local-Secret": secret})
    revision = uuid4()

    def make_error(status: int, detail: str) -> requests.HTTPError:
        resp = requests.Response()
        resp.status_code = status
        resp._content = json.dumps({"detail": detail}).encode("utf-8")
        return requests.HTTPError(f"HTTP {status}", response=resp)

    remote.document_request.side_effect = make_error(409, "Редакция уже в обработке")
    res_409 = api_client.post(f"/api/local/documents/registry/{revision}/cancel")
    assert res_409.status_code == 409
    assert res_409.json()["detail"] == "Редакция уже в обработке"

    remote.document_request.side_effect = make_error(422, "Некорректный диапазон фрагмента")
    res_422 = api_client.post(f"/api/local/documents/registry/{revision}/cancel")
    assert res_422.status_code == 422
    assert res_422.json()["detail"] == "Некорректный диапазон фрагмента"

    remote.document_request.side_effect = make_error(409, "Traceback: sqlalchemy error with password=secret")
    res_unsafe = api_client.post(f"/api/local/documents/registry/{revision}/cancel")
    assert res_unsafe.status_code == 409
    assert res_unsafe.json()["detail"] == "Document operation unavailable"
