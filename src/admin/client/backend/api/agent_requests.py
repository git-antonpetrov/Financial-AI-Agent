"""Принимает решения по заявкам агентов."""

from fastapi import APIRouter, Query
from pydantic import BaseModel, Field

from ..remote import agent_requests
from .dependencies import AuthorizedClient
from .errors import remote_errors

router = APIRouter(prefix="/api/local/agent-requests")


class AgentBatchRequest(BaseModel):
    """Содержит список выбранных заявок."""

    request_ids: list[int] = Field(..., min_length=1)


@router.get("")
def pending(
    client: AuthorizedClient,
    skip: int | None = Query(default=None, ge=0),
    limit: int | None = Query(default=None, ge=1, le=100),
) -> list[dict]:
    """Читает заявки текущей сессии вместе со связанными редакциями."""
    with remote_errors():
        if skip is None and limit is None:
            return agent_requests.get_agent_requests(client)
        return agent_requests.get_agent_requests(client, skip=skip, limit=limit)


@router.post("/approve")
def approve(client: AuthorizedClient, req: AgentBatchRequest) -> dict:
    """Одобряет заявки пакетом и возвращает попозиционный результат."""
    with remote_errors():
        return agent_requests.approve_agent_requests(client, req.request_ids)


@router.post("/reject")
def reject(client: AuthorizedClient, req: AgentBatchRequest) -> dict:
    """Отклоняет заявки пакетом и возвращает попозиционный результат."""
    with remote_errors():
        return agent_requests.reject_agent_requests(client, req.request_ids)
