"""Обрабатывает заявки агентов."""

from typing import Any

from .session import RemoteAdminClient


def get_agent_requests(
    client: RemoteAdminClient, *, skip: int | None = None, limit: int | None = None
) -> list[dict[str, Any]]:
    """Возвращает список заявок на нормативные документы от ядра со связанными редакциями."""
    params: dict[str, int] = {}
    if skip is not None:
        params["skip"] = skip
    if limit is not None:
        params["limit"] = limit
    resp = client.request("GET", "/api/agent-requests", params=params or None)
    return resp.json()


def approve_agent_requests(client: RemoteAdminClient, request_ids: list[int]) -> dict[str, Any]:
    """Одобряет выбранные заявки на пополнение RAG и возвращает статус по каждой заявке."""
    resp = client.request("POST", "/api/agent-requests/approve", json={"request_ids": request_ids})
    return resp.json()


def reject_agent_requests(client: RemoteAdminClient, request_ids: list[int]) -> dict[str, Any]:
    """Отклоняет выбранные заявки на пополнение RAG и возвращает статус по каждой заявке."""
    resp = client.request("POST", "/api/agent-requests/reject", json={"request_ids": request_ids})
    return resp.json()
