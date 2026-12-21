"""Передаёт запросы журнала аудита."""

from fastapi import APIRouter, Query

from ..remote import audit
from .dependencies import AuthorizedClient
from .errors import remote_errors

router = APIRouter(prefix="/api/local/audit")


@router.get("/logs")
def logs(
    client: AuthorizedClient,
    limit: int = 50,
    offset: int = 0,
    actor: str | None = None,
    action: str | None = None,
    event_status: str | None = Query(None, alias="status"),
) -> dict:
    """Возвращает журнал с выбранными фильтрами."""
    with remote_errors():
        return audit.get_audit_logs(client, limit=limit, offset=offset, actor=actor, action=action, status=event_status)


@router.get("/verify")
def verify(client: AuthorizedClient) -> dict:
    """Проверяет целостность цепочки событий."""
    with remote_errors():
        return audit.verify_audit_log(client)
