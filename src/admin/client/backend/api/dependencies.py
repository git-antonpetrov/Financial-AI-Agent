"""Предоставляет зависимости текущего экземпляра приложения."""

from typing import Annotated

from fastapi import Depends, HTTPException, Request

from ..remote.session import RemoteAdminClient


def remote_client(request: Request) -> RemoteAdminClient:
    """Возвращает клиент, принадлежащий данному приложению."""
    return request.app.state.remote_client


Client = Annotated[RemoteAdminClient, Depends(remote_client)]


def authenticated_client(client: Client) -> RemoteAdminClient:
    """Отклоняет действия без активного входа."""
    if not client.is_authenticated():
        raise HTTPException(401, "Admin session not authenticated")
    return client


AuthorizedClient = Annotated[RemoteAdminClient, Depends(authenticated_client)]
