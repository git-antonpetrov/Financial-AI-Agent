"""
Модуль неизменяемого журнала аудита (Tamper-evident Hash-chained Audit Log).
Реализует криптографическую связку записей (hash-chaining) по аналогии с блокчейном:
каждая новая запись включает хэш предыдущей (prev_hash), делая ретроспективную
модификацию или удаление записей математически обнаруживаемыми.
"""

import hashlib
import inspect
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from src.admin.servers.shared.db import models
from src.common.logging import log_error, log_warning

GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"


def format_audit_timestamp(dt: datetime) -> str:
    """Приводит дату и время к строгому формату UTC ISO 8601 для воспроизводимого хеширования."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.isoformat()


def compute_audit_hash(
    timestamp_str: str,
    actor: str,
    actor_ip: str | None,
    action: str,
    resource: str | None,
    status: str,
    details: str | None,
    prev_hash: str,
) -> str:
    """
    Вычисляет криптографический SHA-256 хэш записи аудита на основе канонического строкового представления.
    Формат: {timestamp}|{actor}|{actor_ip}|{action}|{resource}|{status}|{details}|{prev_hash}
    """
    payload = "|".join(
        [
            timestamp_str.strip(),
            actor.strip(),
            (actor_ip or "").strip(),
            action.strip(),
            (resource or "").strip(),
            status.strip(),
            (details or "").strip(),
            prev_hash.strip(),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


async def log_audit_event(
    db: AsyncSession | None,
    actor: str,
    action: str,
    status: str = "SUCCESS",
    resource: str | None = None,
    actor_ip: str | None = None,
    details: Any | None = None,
    timestamp: datetime | None = None,
) -> models.AuditLog | None:
    """
    Атомарно создает новую запись в криптографически связанном журнале аудита.
    Автоматически извлекает хэш последней записи и формирует неразрывную цепочку.
    """
    if db is None:
        return None

    if timestamp is None:
        timestamp = datetime.now(UTC)

    # Приведение details к строковому формату (JSON при словаре/списке)
    details_str: str | None = None
    if details is not None:
        if isinstance(details, (dict, list)):
            details_str = json.dumps(details, ensure_ascii=False, sort_keys=True)
        else:
            details_str = str(details)

    actor_str = getattr(actor, "username", str(actor)) if not isinstance(actor, str) else actor

    # Защита от состояния гонки при параллельных транзакциях в PostgreSQL
    try:
        bind = getattr(db, "get_bind", lambda: None)() if hasattr(db, "get_bind") else None
        if bind and getattr(bind, "dialect", None) and getattr(bind.dialect, "name", "") == "postgresql":
            # Глобальный хэшированный advisory lock для строгой последовательности всей цепочки аудита
            lock_id = (
                int(
                    hashlib.md5(b"audit_chain_global_sequence_lock").hexdigest()[:8],
                    16,
                )
                - 2147483648
            )
            lock_res = db.execute(
                text("SELECT pg_advisory_xact_lock(:lock_id)"),
                {"lock_id": lock_id},
            )
            if inspect.isawaitable(lock_res):
                await lock_res
    except Exception:
        log_warning(
            "Audit",
            "Сбой взятия advisory lock для журнала аудита",
        )
        raise RuntimeError("Запись аудита отклонена: advisory lock недоступен") from None

    # Получение последней записи в журнале (Fail-Closed: ошибка БД не маскируется)
    prev_hash = GENESIS_HASH
    query_last = select(models.AuditLog).order_by(models.AuditLog.id.desc()).limit(1)
    res = db.execute(query_last)
    if inspect.isawaitable(res):
        res = await res
    last_log = res.scalars().first() if hasattr(res, "scalars") and callable(res.scalars) else None
    if last_log and getattr(last_log, "record_hash", None) and isinstance(last_log.record_hash, str):
        prev_hash = last_log.record_hash

    ts_str = format_audit_timestamp(timestamp)
    record_hash = compute_audit_hash(
        timestamp_str=ts_str,
        actor=actor_str,
        actor_ip=actor_ip,
        action=action,
        resource=resource,
        status=status,
        details=details_str,
        prev_hash=prev_hash,
    )

    audit_entry = models.AuditLog(
        timestamp=timestamp,
        actor=actor_str,
        actor_ip=actor_ip,
        action=action,
        resource=resource,
        status=status,
        details=details_str,
        prev_hash=prev_hash,
        record_hash=record_hash,
    )

    try:
        db.add(audit_entry)
        commit_res = db.commit()
        if inspect.isawaitable(commit_res):
            await commit_res
        refresh_res = db.refresh(audit_entry)
        if inspect.isawaitable(refresh_res):
            await refresh_res
    except Exception:
        log_error("Audit", "Критический сбой сохранения записи аудита")
        try:
            rb_res = db.rollback()
            if inspect.isawaitable(rb_res):
                await rb_res
        except Exception:
            pass
        raise RuntimeError("Audit failure: could not persist tamper-evident audit record") from None

    return audit_entry


_AUDIT_VERIFY_BATCH_SIZE = 500


async def verify_audit_chain(
    db: AsyncSession,
    batch_size: int = _AUDIT_VERIFY_BATCH_SIZE,
) -> dict[str, Any]:
    """Проверяет криптографическую целостность всей цепочки журнала аудита батчами по id.

    Выявляет подделку данных внутри записей, удаление строк и ретроспективную вставку
    без загрузки всей таблицы в память.

    Аргументы:
        db: Асинхронная сессия базы данных.
        batch_size: Максимальное число записей в одном запросе (должно быть больше нуля).

    Возвращает:
        Словарь с результатом проверки: ``is_valid``, ``total_records``, ``broken_record_id``
        и текстовым описанием ``details``.

    Вызывает:
        ValueError: Передан неположительный размер батча.
    """
    if batch_size <= 0:
        raise ValueError("Размер батча проверки аудита должен быть положительным")

    expected_prev_hash = GENESIS_HASH
    last_id: int | None = None
    total_records = 0

    while True:
        query = select(models.AuditLog)
        if last_id is not None:
            query = query.where(models.AuditLog.id > last_id)
        query = query.order_by(models.AuditLog.id.asc()).limit(batch_size)
        res = await db.execute(query)
        batch = list(res.scalars().all())
        if not batch:
            break

        for entry in batch:
            idx = total_records
            total_records += 1

            # 1. Проверка связности с предыдущей записью.
            if entry.prev_hash != expected_prev_hash:
                return {
                    "is_valid": False,
                    "total_records": total_records,
                    "broken_record_id": entry.id,
                    "broken_record_index": idx,
                    "details": (
                        f"Нарушение целостности цепочки (разрыв связи) на записи id={entry.id}: "
                        f"ожидался prev_hash='{expected_prev_hash}', фактически='{entry.prev_hash}'"
                    ),
                }

            # 2. Проверка неизменности самой записи (пересчёт хэша).
            ts_str = format_audit_timestamp(entry.timestamp)
            recomputed_hash = compute_audit_hash(
                timestamp_str=ts_str,
                actor=entry.actor,
                actor_ip=entry.actor_ip,
                action=entry.action,
                resource=entry.resource,
                status=entry.status,
                details=entry.details,
                prev_hash=entry.prev_hash,
            )

            if entry.record_hash != recomputed_hash:
                return {
                    "is_valid": False,
                    "total_records": total_records,
                    "broken_record_id": entry.id,
                    "broken_record_index": idx,
                    "details": (
                        f"Обнаружена подделка данных (Tamper detected) на записи id={entry.id}: "
                        f"хэш в базе='{entry.record_hash}', вычисленный='{recomputed_hash}'"
                    ),
                }

            expected_prev_hash = entry.record_hash

        next_last_id = batch[-1].id
        if len(batch) < batch_size or (last_id is not None and next_last_id <= last_id):
            break
        last_id = next_last_id

    if total_records == 0:
        return {
            "is_valid": True,
            "total_records": 0,
            "broken_record_id": None,
            "details": "Журнал аудита пуст, цепочка не содержит записей.",
        }

    return {
        "is_valid": True,
        "total_records": total_records,
        "broken_record_id": None,
        "details": f"Криптографическая цепочка полностью подтверждена: проверено {total_records} записей.",
    }


async def get_audit_logs(
    db: AsyncSession,
    limit: int = 50,
    offset: int = 0,
    actor: str | None = None,
    action: str | None = None,
    status: str | None = None,
) -> tuple[list[models.AuditLog], int]:
    """Возвращает список записей журнала аудита с фильтрацией и постраничной навигацией."""
    count_stmt = select(func.count(models.AuditLog.id))
    query = select(models.AuditLog)

    if actor:
        count_stmt = count_stmt.where(models.AuditLog.actor == actor)
        query = query.where(models.AuditLog.actor == actor)
    if action:
        count_stmt = count_stmt.where(models.AuditLog.action == action)
        query = query.where(models.AuditLog.action == action)
    if status:
        count_stmt = count_stmt.where(models.AuditLog.status == status)
        query = query.where(models.AuditLog.status == status)

    total_count_res = await db.execute(count_stmt)
    total_count = total_count_res.scalar_one()

    query = query.order_by(models.AuditLog.id.desc()).offset(offset).limit(limit)
    res = await db.execute(query)
    items = res.scalars().all()

    return list(items), total_count


async def get_audit_summary(db: AsyncSession) -> dict[str, Any]:
    """Возвращает агрегированную статистику журнала аудита и статус целостности цепочки."""
    total_res = await db.execute(select(func.count(models.AuditLog.id)))
    total = total_res.scalar_one()

    success_res = await db.execute(select(func.count(models.AuditLog.id)).where(models.AuditLog.status == "SUCCESS"))
    success_count = success_res.scalar_one()

    failure_res = await db.execute(select(func.count(models.AuditLog.id)).where(models.AuditLog.status == "FAILURE"))
    failure_count = failure_res.scalar_one()

    warning_res = await db.execute(select(func.count(models.AuditLog.id)).where(models.AuditLog.status == "WARNING"))
    warning_count = warning_res.scalar_one()

    last_res = await db.execute(select(models.AuditLog).order_by(models.AuditLog.id.desc()).limit(1))
    last_log = last_res.scalars().first()

    verification = await verify_audit_chain(db)

    return {
        "total_records": total,
        "success_count": success_count,
        "failure_count": failure_count,
        "warning_count": warning_count,
        "last_event": last_log,
        "is_chain_intact": verification["is_valid"],
        "verification_details": verification["details"],
    }
