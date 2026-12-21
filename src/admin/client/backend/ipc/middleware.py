"""Защищает локальный API от посторонних процессов и браузерных запросов."""

import secrets

from fastapi import Request, Response
from starlette.middleware.base import RequestResponseEndpoint


async def ipc_security_guard(request: Request, call_next: RequestResponseEndpoint) -> Response:
    """Допускает только запросы локального транспорта с секретом текущего запуска."""
    if request.headers.get("origin"):
        return Response("Forbidden: Invalid origin", status_code=403)
    if request.headers.get("sec-fetch-site") == "cross-site":
        return Response("Forbidden: Cross-site request rejected", status_code=403)
    secret = request.app.state.ipc_secret
    if not secret:
        return Response("Forbidden: IPC secret is not configured", status_code=403)
    token = request.headers.get("x-local-secret", "").strip()
    if not token or not secrets.compare_digest(token.encode(), secret.encode()):
        return Response("Forbidden: Invalid or missing IPC secret", status_code=403)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response
