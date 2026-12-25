"""Обслуживает заявки и системные настройки административного API."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from src.admin.servers.shared.db import models


async def get_agent_requests(db: AsyncSession, skip: int = 0, limit: int = 50) -> list[models.AgentRequest]:
    """Возвращает список заявок RAG с пагинацией."""
    result = await db.execute(
        select(models.AgentRequest).order_by(models.AgentRequest.created_at.desc()).offset(skip).limit(limit)
    )
    return list(result.scalars().all())


async def get_linked_revisions_for_requests(
    db: AsyncSession, request_ids: list[int]
) -> dict[int, list[dict[str, Any]]]:
    """Возвращает связанные редакции реестра для переданных заявок агентов."""
    if not request_ids:
        return {}
    bind = db.get_bind() if hasattr(db, "get_bind") else None
    if bind is None or getattr(getattr(bind, "dialect", None), "name", None) != "postgresql":
        return {}
    linked: dict[int, list[dict[str, Any]]] = {}
    try:
        async with db.begin_nested():
            result = await db.execute(
                text(
                    """SELECT o.request_id, r.document_id::text, o.origin_id::text, o.revision_id::text,
                              o.upload_id::text, o.uploaded_by, o.uploaded_at
                       FROM document_registry.document_origins o
                       JOIN document_registry.revisions r ON r.revision_id = o.revision_id
                       WHERE o.source_type = 'agent_request' AND o.request_id = ANY(:ids)
                       ORDER BY o.uploaded_at DESC, o.origin_id ASC"""
                ),
                {"ids": list(dict.fromkeys(request_ids))},
            )
            for row in result.mappings():
                req_id = int(row["request_id"])
                linked.setdefault(req_id, []).append(
                    {
                        "document_id": str(row["document_id"]),
                        "origin_id": str(row["origin_id"]),
                        "revision_id": str(row["revision_id"]),
                        "upload_id": str(row["upload_id"]),
                        "uploaded_by": str(row["uploaded_by"]),
                        "uploaded_at": row["uploaded_at"],
                    }
                )
    except Exception:
        return {}
    return linked


async def update_agent_request_status(
    db: AsyncSession,
    request_ids: list[int],
    status: str,
    *,
    actor: str | None = None,
) -> list[dict[str, Any]]:
    """Атомарно обновляет статус пакета заявок под блокировкой FOR UPDATE.

    Заявки в противоположном статусе не перезаписываются; повтор того же статуса
    обрабатывается идемпотентно без увеличения версии.
    """
    unique_ids = list(dict.fromkeys(request_ids))
    if not unique_ids:
        return []
    query = (
        select(models.AgentRequest)
        .where(models.AgentRequest.id.in_(unique_ids))
        .order_by(models.AgentRequest.id)
        .with_for_update()
    )
    result = await db.execute(query)
    rows = {req.id: req for req in result.scalars().all()}
    now = datetime.now(UTC)
    results: list[dict[str, Any]] = []
    for req_id in unique_ids:
        req = rows.get(req_id)
        if req is None:
            results.append(
                {
                    "request_id": req_id,
                    "status": "not_found",
                    "changed": False,
                    "version": None,
                    "error": "Заявка не найдена",
                    "error_code": "not_found",
                }
            )
            continue
        current_version = int(getattr(req, "version", None) or 1)
        if req.status == status:
            results.append(
                {
                    "request_id": req_id,
                    "status": req.status,
                    "changed": False,
                    "version": current_version,
                    "error": None,
                    "error_code": None,
                }
            )
            continue
        if req.status != "pending":
            results.append(
                {
                    "request_id": req_id,
                    "status": req.status,
                    "changed": False,
                    "version": current_version,
                    "error": f"Заявка уже находится в статусе '{req.status}'",
                    "error_code": "already_processed",
                }
            )
            continue
        req.status = status
        req.version = current_version + 1
        req.updated_at = now
        if status == "approved":
            req.approved_by = actor
            req.approved_at = now
        elif status == "rejected":
            req.rejected_by = actor
            req.rejected_at = now
        results.append(
            {
                "request_id": req_id,
                "status": status,
                "changed": True,
                "version": req.version,
                "error": None,
                "error_code": None,
            }
        )
    await db.commit()
    return results


async def get_system_setting(db: AsyncSession, key: str) -> str | None:
    """Извлекает системную настройку по ключу с прозрачной расшифровкой значения."""
    query = select(models.SystemSetting).where(models.SystemSetting.key == key)
    result = await db.execute(query)
    setting = result.scalars().first()
    return setting.value if setting else None


async def set_system_setting(
    db: AsyncSession, key: str, value: str, description: str | None = None
) -> models.SystemSetting:
    """Сохраняет или обновляет системную настройку с прозрачным шифрованием AES-256-GCM при записи."""
    query = select(models.SystemSetting).where(models.SystemSetting.key == key)
    result = await db.execute(query)
    setting = result.scalars().first()
    if setting:
        setting.value = value
        if description is not None:
            setting.description = description
    else:
        setting = models.SystemSetting(key=key, value=value, description=description)
        db.add(setting)
    await db.commit()
    await db.refresh(setting)
    return setting
