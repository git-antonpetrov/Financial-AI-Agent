"""Согласует локальный контракт и передаёт состояние приложения."""

import json
import os
from collections.abc import AsyncIterator

from fastapi import APIRouter, Query, Request
from fastapi.responses import StreamingResponse

router = APIRouter(prefix="/ipc")


@router.get("/ready")
async def ready() -> dict:
    """Подтверждает версию и идентификатор процесса, обслуживающего соединение."""
    return {"version": 1, "pid": os.getpid(), "capabilities": ["snapshot", "events"]}


@router.get("/state")
async def state(request: Request) -> dict:
    """Отдаёт единый снимок с позицией начала подписки."""
    return request.app.state.monitor.snapshot()


@router.get("/events")
async def events(
    request: Request, instance_id: str, session_id: str, after: int = Query(ge=0, le=2**63 - 1)
) -> StreamingResponse:
    """Подключает окно к журналу с указанной позиции."""
    monitor = request.app.state.monitor

    async def stream() -> AsyncIterator[str]:
        """Передаёт события SSE и проверяет доступность потока при простое."""
        async for event in monitor.events(instance_id, session_id, after):
            yield ": keepalive\n\n" if event is None else f"data: {json.dumps(event)}\n\n"

    return StreamingResponse(stream(), media_type="text/event-stream")
