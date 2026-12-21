"""Предоставляет маршруты чтения, одобрения и отклонения заявок агентов."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from src.admin.servers.app.db import crud, schemas
from src.admin.servers.app.db.database import get_db
from src.admin.servers.app.security import CurrentUser, Permission, require_permission
from src.admin.servers.shared.db import audit

router = APIRouter(tags=["AgentRequests"])


def _batch_status(results: list[dict]) -> str:
    """Вычисляет агрегированный статус пакетного действия по результатам отдельных заявок."""
    if not results:
        return "ok"
    errors = sum(1 for item in results if item.get("error") is not None)
    if errors == 0:
        return "ok"
    if errors == len(results):
        return "error"
    return "partial"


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
    """Возвращает список заявок RAG с пагинацией и привязанными редакциями реестра."""
    requests = await crud.get_agent_requests(db, skip=skip, limit=limit)
    linked = await crud.get_linked_revisions_for_requests(db, [req.id for req in requests])
    items: list[schemas.AgentRequestResponse] = []
    for req in requests:
        items.append(
            schemas.AgentRequestResponse(
                id=req.id,
                agent_name=req.agent_name,
                document_name_ru=req.document_name_ru,
                document_name_en=req.document_name_en,
                justification_ru=req.justification_ru,
                justification_en=req.justification_en,
                status=req.status,
                created_at=req.created_at,
                version=int(getattr(req, "version", None) or 1),
                approved_by=getattr(req, "approved_by", None),
                approved_at=getattr(req, "approved_at", None),
                rejected_by=getattr(req, "rejected_by", None),
                rejected_at=getattr(req, "rejected_at", None),
                linked_revisions=[
                    schemas.LinkedRevisionResponse(**entry) for entry in linked.get(req.id, [])
                ],
            )
        )
    return items


@router.post("/api/agent-requests/approve", response_model=schemas.BatchActionResponse)
async def approve_agent_requests(
    req: schemas.AgentRequestBatchAction,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.REQUESTS_MANAGE)),
):
    """Одобряет пакет заявок RAG по переданным идентификаторам."""
    results = await crud.update_agent_request_status(
        db, req.request_ids, "approved", actor=current_admin.username
    )
    batch_status = _batch_status(results)
    await audit.log_audit_event(
        db,
        actor=current_admin,
        action="REQUESTS_APPROVED",
        status="SUCCESS" if batch_status != "error" else "FAILURE",
        details={
            "request_ids": req.request_ids,
            "changed_ids": [item["request_id"] for item in results if item["changed"]],
            "count": len(req.request_ids),
            "result": batch_status,
        },
    )
    return schemas.BatchActionResponse(
        status=batch_status,
        results=[schemas.AgentRequestActionResult(**item) for item in results],
    )


@router.post("/api/agent-requests/reject", response_model=schemas.BatchActionResponse)
async def reject_agent_requests(
    req: schemas.AgentRequestBatchAction,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.REQUESTS_MANAGE)),
):
    """Отклоняет пакет заявок RAG по переданным идентификаторам."""
    results = await crud.update_agent_request_status(
        db, req.request_ids, "rejected", actor=current_admin.username
    )
    batch_status = _batch_status(results)
    await audit.log_audit_event(
        db,
        actor=current_admin,
        action="REQUESTS_REJECTED",
        status="SUCCESS" if batch_status != "error" else "FAILURE",
        details={
            "request_ids": req.request_ids,
            "changed_ids": [item["request_id"] for item in results if item["changed"]],
            "count": len(req.request_ids),
            "result": batch_status,
        },
    )
    return schemas.BatchActionResponse(
        status=batch_status,
        results=[schemas.AgentRequestActionResult(**item) for item in results],
    )
