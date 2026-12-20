"""Предоставляет маршруты чтения, одобрения и отклонения заявок агентов."""

import sys

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from src.admin.servers.app.db import crud, schemas
from src.admin.servers.shared.db import audit
from src.admin.servers.app.db.database import get_db
from src.admin.servers.app.security import CurrentUser, Permission, require_permission

router = APIRouter(tags=["AgentRequests"])


def _get_crud():
    """Возвращает модуль CRUD с учётом возможных тестовых подмен на app."""
    app_mod = sys.modules.get("src.admin.servers.app.app")
    return getattr(app_mod, "crud", crud) if app_mod is not None else crud


@router.get("/api/agent-requests", response_model=list[schemas.AgentRequestResponse])
async def read_agent_requests(
    skip: int = Query(default=0, ge=0, description="Количество пропускаемых записей"),
    limit: int = Query(
        default=50,
        ge=1,
        le=100,
        description="Количество возвращаемых записей (максимум 100)",
    ),
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.REQUESTS_READ)),
):
    """
    Возвращает список заявок RAG с поддержкой пагинации через skip и limit.
    """
    requests = await _get_crud().get_agent_requests(db, skip=skip, limit=limit)
    return requests


@router.post("/api/agent-requests/approve", response_model=schemas.BatchActionResponse)
async def approve_agent_requests(
    req: schemas.AgentRequestBatchAction,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.REQUESTS_MANAGE)),
):
    """Одобряет пакет заявок RAG по переданным идентификаторам."""
    await _get_crud().update_agent_request_status(db, req.request_ids, "approved")
    await audit.log_audit_event(
        db,
        actor=current_admin,
        action="REQUESTS_APPROVED",
        status="SUCCESS",
        details={"request_ids": req.request_ids, "count": len(req.request_ids)},
    )
    return schemas.BatchActionResponse(status="ok")


@router.post("/api/agent-requests/reject", response_model=schemas.BatchActionResponse)
async def reject_agent_requests(
    req: schemas.AgentRequestBatchAction,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.REQUESTS_MANAGE)),
):
    """Отклоняет пакет заявок RAG по переданным идентификаторам."""
    await _get_crud().update_agent_request_status(db, req.request_ids, "rejected")
    await audit.log_audit_event(
        db,
        actor=current_admin,
        action="REQUESTS_REJECTED",
        status="SUCCESS",
        details={"request_ids": req.request_ids, "count": len(req.request_ids)},
    )
    return schemas.BatchActionResponse(status="ok")
