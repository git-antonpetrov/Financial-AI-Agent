"""Защищает локальный API от посторонних процессов и браузерных запросов."""

import secrets

from fastapi import Request, Response
from starlette.middleware.base import RequestResponseEndpoint

from ..api.errors import error_response


async def ipc_security_guard(request: Request, call_next: RequestResponseEndpoint) -> Response:
    """Допускает только запросы локального транспорта с секретом текущего запуска."""
    if request.headers.get("origin"):
        return error_response(403, "Forbidden: Invalid origin")
    if request.headers.get("sec-fetch-site") == "cross-site":
        return error_response(403, "Forbidden: Cross-site request rejected")
    secret = request.app.state.ipc_secret
    if not secret:
        return error_response(403, "Forbidden: IPC secret is not configured")
    token = request.headers.get("x-local-secret", "").strip()
    if not token or not secrets.compare_digest(token.encode(), secret.encode()):
        return error_response(403, "Forbidden: Invalid or missing IPC secret")
    monitor = request.app.state.monitor
    session_id = monitor.snapshot()["session_id"]
    request.state.session_id = session_id
    request.state.generation = monitor.generation
    response = await call_next(request)
    monitor.snapshot()
    if hasattr(request.state, "probe"):
        monitor.probe(session_id, request.state.probe)
    if response.status_code < 300 and request.method == "POST" and request.url.path == "/api/local/workstation":
        request.app.state.jobs.scheduler.wake()
        monitor.publish("workstation")
    response.headers["Cache-Control"] = "no-store"
    return response
