"""Предоставляет маршруты просмотра, проверки целостности и сводки журнала аудита."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from src.admin.servers.app.db import schemas
from src.admin.servers.shared.db import audit
from src.admin.servers.app.db.database import get_db
from src.admin.servers.app.security import CurrentUser, Permission, require_permission

router = APIRouter(tags=["Audit"])


@router.get("/api/audit/logs", response_model=schemas.AuditLogListResponse)
async def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200, description="Количество записей на страницу"),
    offset: int = Query(default=0, ge=0, description="Смещение пагинации"),
    actor: str | None = Query(default=None, description="Фильтр по инициатору действия"),
    action: str | None = Query(default=None, description="Фильтр по типу действия"),
    status: str | None = Query(default=None, description="Фильтр по статусу (SUCCESS, FAILURE, WARNING)"),
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.AUDIT_READ)),
):
    """
    Возвращает постраничный список записей журнала аудита с хэш-цепочкой и возможностью фильтрации.
    Доступен только авторизованным администраторам.
    """
    items, total = await audit.get_audit_logs(db, limit=limit, offset=offset, actor=actor, action=action, status=status)
    return schemas.AuditLogListResponse(total=total, items=items, limit=limit, offset=offset)


@router.get("/api/audit/verify", response_model=schemas.AuditVerifyResponse)
async def verify_audit_trail(
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.AUDIT_VERIFY)),
):
    """
    Запускает криптографическую верификацию всей цепочки записей журнала аудита (Tamper Detection).
    Проверяет целостность каждого SHA-256 хэша и связь prev_hash -> record_hash.
    """
    result = await audit.verify_audit_chain(db)
    return schemas.AuditVerifyResponse(**result)


@router.get("/api/audit/summary", response_model=schemas.AuditSummaryResponse)
async def get_audit_trail_summary(
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.AUDIT_READ)),
):
    """
    Возвращает статистику журнала аудита и актуальный статус криптографической целостности цепочки.
    """
    summary = await audit.get_audit_summary(db)
    return schemas.AuditSummaryResponse(**summary)
