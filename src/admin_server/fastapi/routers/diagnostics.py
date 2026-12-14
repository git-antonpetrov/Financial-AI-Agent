"""Измеряет доступность известных зависимостей из контейнера административного API."""

import asyncio
import ssl
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from asyncpg import PostgresError
from cryptography import x509
from db.database import engine
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

_ROOT_CA = Path("/certs/ca.crt")
_LOCAL_CERTS = {
    "Root CA": _ROOT_CA,
    "Admin API": Path("/certs/admin_server.crt"),
    "CA продления": Path("/run/admin-device-renewal-ca/ca.crt"),
}
_TIMEOUT_SECONDS = 2
_CACHE_SECONDS = 10


class Certificate(BaseModel):
    """Показывает срок действия без передачи самого сертификата."""

    name: str
    status: Literal["valid", "pending", "expired", "expiring", "unavailable"] = "unavailable"
    expires_at: datetime | None = None


class Check(BaseModel):
    """Описывает результат одной проверки и задержку в миллисекундах."""

    name: str
    checked_at: datetime | None
    status: Literal["ok", "unavailable", "violation"] = "unavailable"
    latency_ms: float | None = None


def rag_observation(verified_at: tuple[datetime, float] | None) -> Check:
    """Показывает только недавний факт аутентификации входящего запроса без повторной отправки."""
    name = "RAG · mTLS + signature"
    if verified_at is not None:
        stamp, tick = verified_at
        elapsed = time.monotonic() - tick
        if 0 <= elapsed <= 120 and timedelta() <= datetime.now(UTC) - stamp <= timedelta(seconds=120):
            return Check(name=name, status="ok", checked_at=stamp)
    return Check(name=name, checked_at=None)


def _validity(name: str, cert: x509.Certificate) -> Certificate:
    """Проверяет временной интервал сертификата в UTC."""
    now = datetime.now(UTC)
    end = cert.not_valid_after_utc
    if now < cert.not_valid_before_utc:
        status = "pending"
    elif end <= now:
        status = "expired"
    elif end - now <= timedelta(days=15):
        status = "expiring"
    else:
        status = "valid"
    return Certificate(name=name, status=status, expires_at=end)


def _local_certificate(name: str, path: Path) -> Certificate:
    """Читает публичный сертификат только из известного монтирования."""
    try:
        return _validity(name, x509.load_pem_x509_certificate(path.read_bytes()))
    except (OSError, ValueError):
        return Certificate(name=name)


class _PlainDatabaseSession(Exception):
    """Отмечает подтверждённое отсутствие TLS на проверенной сессии."""


async def _database() -> None:
    """Проверяет TLS ровно на том соединении, через которое выполнен запрос."""
    async with engine.connect() as connection:
        protected = await connection.scalar(
            text("SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()")
        )
        if protected is False:
            raise _PlainDatabaseSession
        if protected is not True:
            raise ValueError("PostgreSQL не предоставил состояние TLS")


async def _peer(host: str, port: int) -> x509.Certificate:
    """Проверяет имя и цепочку TLS на фиксированном адресе без передачи пароля."""
    context = ssl.create_default_context(cafile=str(_ROOT_CA))
    _, writer = await asyncio.open_connection(host, port, ssl=context, server_hostname=host)
    try:
        peer = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        return x509.load_der_x509_certificate(peer)
    finally:
        writer.close()


async def _measure(
    name: str, operation: Callable[[], Awaitable[x509.Certificate | None]],
) -> tuple[Check, x509.Certificate | None]:
    """Ограничивает проверку по времени и исключает ошибки транспорта из ответа."""
    start = time.monotonic()
    try:
        async with asyncio.timeout(_TIMEOUT_SECONDS):
            certificate = await operation()
    except (ssl.SSLCertVerificationError, _PlainDatabaseSession):
        return Check(name=name, checked_at=datetime.now(UTC), status="violation"), None
    except (OSError, ValueError, SQLAlchemyError, PostgresError):
        return Check(name=name, checked_at=datetime.now(UTC)), None
    latency_ms = round((time.monotonic() - start) * 1000, 2)
    return Check(name=name, checked_at=datetime.now(UTC), status="ok", latency_ms=latency_ms), certificate


_lock = asyncio.Lock()
_expires_at = 0.0
_cached: tuple[list[Certificate], list[Check]] | None = None


async def diagnostics() -> tuple[list[Certificate], list[Check]]:
    """Объединяет одновременные запросы и ограничивает частоту активных проб."""
    global _expires_at, _cached
    async with _lock:
        if _cached is not None and time.monotonic() < _expires_at:
            return _cached
        certificates = [_local_certificate(name, path) for name, path in _LOCAL_CERTS.items()]
        results = await asyncio.gather(
            _measure("PostgreSQL · TLS (pg_stat_ssl)", _database),
            _measure("Redis · TLS", lambda: _peer("redis", 6379)),
            _measure("MinIO · TLS", lambda: _peer("minio", 9000)),
        )
        for check, peer in results[1:]:
            certificates.append(_validity(check.name, peer) if peer else Certificate(name=check.name))
        _cached = certificates, [check for check, _ in results]
        _expires_at = time.monotonic() + _CACHE_SECONDS
        return _cached
