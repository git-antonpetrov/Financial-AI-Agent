"""Читает и проверяет журнал аудита."""

from typing import Any

from .session import RemoteAdminClient


def get_audit_logs(
    client: RemoteAdminClient,
    limit: int = 50,
    offset: int = 0,
    actor: str | None = None,
    action: str | None = None,
    status: str | None = None,
) -> dict[str, Any]:
    """Возвращает страницу записей неизменяемого журнала аудита."""
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if actor:
        params["actor"] = actor
    if action:
        params["action"] = action
    if status:
        params["status"] = status
    resp = client.request("GET", "/api/audit/logs", params=params)
    return resp.json()


def verify_audit_log(client: RemoteAdminClient) -> dict[str, Any]:
    """Криптографически проверяет целостность всей цепочки хешей журнала аудита (Audit Trail Hash-Chain)."""
    resp = client.request("GET", "/api/audit/verify")
    return resp.json()
