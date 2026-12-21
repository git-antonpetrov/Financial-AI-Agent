"""Принимает решения по заявкам агентов."""

from fastapi import APIRouter
from pydantic import BaseModel

from ..remote import agent_requests
from .dependencies import AuthorizedClient
from .errors import remote_errors

router = APIRouter(prefix="/api/local/agent-requests")


class AgentBatchRequest(BaseModel):
    """Содержит список выбранных заявок."""

    request_ids: list[int]


@router.get("")
def pending(client: AuthorizedClient) -> list[dict]:
    """Читает заявки текущей сессии."""
    with remote_errors():
        return agent_requests.get_agent_requests(client)


@router.post("/approve")
def approve(client: AuthorizedClient, req: AgentBatchRequest) -> dict:
    """Одобряет заявки пакетом."""
    with remote_errors():
        return agent_requests.approve_agent_requests(client, req.request_ids)


@router.post("/reject")
def reject(client: AuthorizedClient, req: AgentBatchRequest) -> dict:
    """Отклоняет заявки пакетом."""
    with remote_errors():
        return agent_requests.reject_agent_requests(client, req.request_ids)
