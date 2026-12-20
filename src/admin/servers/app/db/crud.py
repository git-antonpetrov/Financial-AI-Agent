"""Обслуживает заявки и системные настройки административного API."""

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.admin.servers.shared.db import models


async def get_agent_requests(db: AsyncSession, skip: int = 0, limit: int = 50) -> list[models.AgentRequest]:
    """Возвращает список заявок RAG с пагинацией."""
    result = await db.execute(
        select(models.AgentRequest).order_by(models.AgentRequest.created_at.desc()).offset(skip).limit(limit)
    )
    return result.scalars().all()


async def update_agent_request_status(db: AsyncSession, request_ids: list[int], status: str):
    """Обновляет статус пакета заявок RAG по их идентификаторам."""
    query = select(models.AgentRequest).where(models.AgentRequest.id.in_(request_ids))
    result = await db.execute(query)
    requests = result.scalars().all()
    for req in requests:
        req.status = status
    await db.commit()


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
