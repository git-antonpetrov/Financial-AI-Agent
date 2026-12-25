"""Точка входа административного API: сборка FastAPI, middleware, lifespan и подключение роутеров."""

import asyncio
import os
from contextlib import asynccontextmanager

# pyrefly: ignore [missing-import]
import redis
from fastapi import FastAPI, HTTPException, Request, status

# pyrefly: ignore [missing-import]
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from src.admin.document_processing.contracts.upload import ORIGIN_CAPABILITY_HEADER

from src.admin.servers.app.db import crud
from src.admin.servers.app.db.database import (
    Base,
    async_session,
    engine,
    grant_rag_api_access,
    grant_vector_access,
    validate_database_env,
)
from src.admin.servers.app.routers.device_renewal import router as admin_device_renewal_router
from src.admin.servers.app.routers.agent_requests import router as agent_requests_router
from src.admin.servers.app.routers.audit import router as audit_router
from src.admin.servers.app.routers.auth import router as auth_router
from src.admin.servers.app.routers.dashboard import router as dashboard_router
from src.admin.servers.app.routers.document_registry import router as registry_router
from src.admin.servers.app.routers.document_upload import router as upload_router
from src.admin.servers.app.routers.two_factor import router as two_factor_router
from src.admin.servers.app.services.registry_store import UPLOAD_BUCKET
from src.admin.servers.app.security import config
from src.admin.servers.app.security import (
    parse_mtls_client_certificate,
    rag_client_fingerprint,
    run_revocation_listener,
    settings,
    verify_mtls_client_certificate,
)
from src.admin.servers.shared.documents.minio_client import create_minio_client
from src.admin.servers.app.services.registry_store import set_minio_client
from src.admin.servers.shared.security._state import _strict_security_enabled
from src.common.logging import log_info, log_warning
from src.common.security.domain_validation import build_service_cors_origins
from src.common.storage.redis_factory import redis_connection_kwargs

VALID_AGENTS = {"main", "bank", "invest", "digital"}

# --- НАСТРОЙКА MINIO ---
MINIO_URL = os.getenv("MINIO_URL") or os.getenv("MINIO_ENDPOINT") or "minio:9000"
MINIO_ACCESS_KEY = os.getenv("MINIO_ACCESS_KEY", "")
MINIO_SECRET_KEY = os.getenv("MINIO_SECRET_KEY", "")

minio_client = create_minio_client(
    endpoint=MINIO_URL,
    access_key=MINIO_ACCESS_KEY,
    secret_key=MINIO_SECRET_KEY,
    secure=settings.MINIO_SECURE,
    ca_certs=os.getenv("MINIO_SSL_CA_CERTS", "/certs/ca.crt"),
)
set_minio_client(minio_client)

# --- НАСТРОЙКА REDIS ---
REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD", "")
REDIS_SSL_CA = os.getenv("REDIS_SSL_CA_CERTS", "/certs/ca.crt")

redis_kwargs = redis_connection_kwargs(
    REDIS_HOST,
    REDIS_PORT,
    REDIS_PASSWORD,
    use_ssl=settings.REDIS_SSL,
    ca_file=REDIS_SSL_CA,
)
redis_client = redis.Redis(**redis_kwargs)
config.redis_client = redis_client



async def _ensure_document_upload_statuses(conn) -> None:
    """Безопасно и идемпотентно обновляет CHECK-ограничение статусов document_registry.uploads.

    В боевой схеме таблица принадлежит владельцу кластера PostgreSQL, а не роли admin_app.
    При нехватке прав вложенная транзакция откатывается без остановки запуска, а ограничение
    обновляется при следующем старте PostgreSQL через document_registry.sql.
    """
    try:
        async with conn.begin_nested():
            row = (
                await conn.execute(
                    text(
                        """SELECT pg_get_constraintdef(c.oid)
                           FROM pg_constraint c
                           JOIN pg_class t ON t.oid = c.conrelid
                           JOIN pg_namespace n ON n.oid = t.relnamespace
                           WHERE n.nspname = 'document_registry'
                             AND t.relname = 'uploads'
                             AND c.conname = 'uploads_status_check'"""
                    )
                )
            ).fetchone()
            definition = str(row[0]) if row and row[0] is not None else ""
            if "needs_review" in definition and "cancelled" in definition:
                return
            await conn.execute(
                text(
                    """ALTER TABLE document_registry.uploads
                       DROP CONSTRAINT IF EXISTS uploads_status_check,
                       ADD CONSTRAINT uploads_status_check
                           CHECK (status IN (
                               'uploading', 'queued', 'running',
                               'needs_review', 'completed', 'failed', 'cancelled'
                           ))"""
                )
            )
            log_info("Database", "Обновлено ограничение статусов document_registry.uploads")
    except Exception as exc:
        log_warning(
            "Database",
            f"Пропущено обновление uploads_status_check при старте app-server "
            f"(требуются права владельца таблицы): {type(exc).__name__}",
        )


async def _close_redis_client(client, label: str) -> None:
    """Корректно закрывает синхронный или асинхронный клиент Redis при завершении работы."""
    if client is None:
        return
    try:
        if hasattr(client, "aclose"):
            await client.aclose()
        elif hasattr(client, "close"):
            res = client.close()
            if asyncio.iscoroutine(res):
                await res
        log_info("Redis", f"Соединение с Redis ({label}) успешно закрыто")
    except Exception as e:
        log_warning("Redis", f"Сбой при закрытии {label}: {e}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Проверяет конфигурацию и готовит таблицы с правами индексатора до начала обработки запросов."""
    # Валидация обязательных настроек перед стартом сервера
    settings.validate_production_env()
    validate_database_env()

    previous_blacklist = config.redis_blacklist
    if previous_blacklist is not None and previous_blacklist is not redis_client:
        await _close_redis_client(previous_blacklist, "previous redis_blacklist")
    config.redis_client = redis_client
    config.redis_blacklist = redis_client

    # Инициализация бакетов MinIO
    if MINIO_ACCESS_KEY and MINIO_SECRET_KEY:
        if not minio_client.bucket_exists(UPLOAD_BUCKET):
            minio_client.make_bucket(UPLOAD_BUCKET)
        for agent in VALID_AGENTS:
            bucket_name = f"knowledge-{agent}"
            if not minio_client.bucket_exists(bucket_name):
                minio_client.make_bucket(bucket_name)
                log_info("MinIO", f"Created bucket: {bucket_name}")

    # Инициализация таблиц БД
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        if conn.dialect.name == "postgresql":
            await conn.execute(text("DROP TABLE IF EXISTS public.documents"))
            await conn.execute(
                text(
                    """ALTER TABLE public.agent_requests
                       ADD COLUMN IF NOT EXISTS version integer NOT NULL DEFAULT 1,
                       ADD COLUMN IF NOT EXISTS approved_by text,
                       ADD COLUMN IF NOT EXISTS approved_at timestamptz,
                       ADD COLUMN IF NOT EXISTS rejected_by text,
                       ADD COLUMN IF NOT EXISTS rejected_at timestamptz,
                       ADD COLUMN IF NOT EXISTS updated_at timestamptz DEFAULT now()"""
                )
            )
            await _ensure_document_upload_statuses(conn)
        await grant_vector_access(conn)
        await grant_rag_api_access(conn)
        log_info("Database", "Database tables created/verified")

    # Загрузка персистентных настроек безопасности из БД с приоритетом над .env
    try:
        async with async_session() as db:
            persisted_totp = await crud.get_system_setting(db, "ADMIN_TOTP_SECRET")
            if persisted_totp:
                settings.ADMIN_TOTP_SECRET = persisted_totp
                log_info(
                    "Security",
                    "ADMIN_TOTP_SECRET успешно загружен из зашифрованной базы данных",
                )
    except Exception as e:
        log_warning("Security", f"Не удалось загрузить настройки безопасности из БД: {e}")

    # Фоновая задача мгновенной синхронизации отозванных сертификатов через Redis Pub/Sub
    listener_task = None
    try:
        listener_task = asyncio.create_task(run_revocation_listener(redis_client))
        log_info("Security", "Фоновый слушатель отзывов Redis запущен")
    except Exception as e:
        log_warning("Security", f"Не удалось запустить фоновый слушатель отзывов: {e}")

    yield

    if listener_task:
        listener_task.cancel()
        try:
            await listener_task
        except asyncio.CancelledError:
            pass

    # Освобождение соединений базы данных и Redis при завершении работы сервера (SEC-18)
    try:
        await engine.dispose()
        log_info("Database", "Пул соединений базы данных успешно освобожден (engine.dispose)")
    except Exception as e:
        log_warning("Database", f"Сбой при вызове engine.dispose: {e}")

    await _close_redis_client(redis_client, "redis_client")
    if config.redis_blacklist is not None and config.redis_blacklist is not redis_client:
        await _close_redis_client(config.redis_blacklist, "redis_blacklist")


_OPENAPI_KWARGS: dict[str, None] = (
    {"docs_url": None, "redoc_url": None, "openapi_url": None}
    if _strict_security_enabled()
    else {}
)
app = FastAPI(title="Financial MAS - Admin Server", version="1.0.0", lifespan=lifespan, **_OPENAPI_KWARGS)


def build_cors_allowed_origins() -> list[str]:
    """Разрешает административные домены и явно настроенные дополнительные источники."""
    return build_service_cors_origins()


app.add_middleware(
    CORSMiddleware,
    allow_origins=build_cors_allowed_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "x-bootstrap-token",
        "x-otp-code",
        "x-client-cert-verify",
        "x-client-cert-subject",
        "x-client-cert-issuer",
        "x-client-cert-serial",
        "x-client-cert-fingerprint",
        "x-signature",
        "x-nonce",
        "x-timestamp",
        "x-cert",
        "x-agent-cert",
        "x-enclave-cert",
        "x-server-cert",
        "x-admin-signature",
        "x-server-signature",
        "x-server-key-fingerprint",
        "x-ack-nonce",
    ],
    expose_headers=[
        "x-admin-signature",
        "x-server-signature",
        "x-server-key-fingerprint",
        "x-server-cert",
        "x-ack-nonce",
        ORIGIN_CAPABILITY_HEADER.lower(),
    ],
)


# SEC-01: Глобальное Middleware принудительной проверки mTLS в Zero-Trust среде


@app.middleware("http")
async def mtls_enforcement_middleware(request: Request, call_next):
    """
    Глобально обеспечивает взаимную TLS-аутентификацию (mTLS) при REQUIRE_MTLS=true.
    Проверяет валидность и статус отзыва клиентского сертификата для всех непубличных эндпоинтов.
    """
    path = request.url.path
    rag_pins = {rag_client_fingerprint(), rag_client_fingerprint(driver=True)} - {""}
    if rag_pins:
        cert_info = parse_mtls_client_certificate(request)
        if (cert_info.get("fingerprint") or "").lower() in rag_pins:
            return JSONResponse(
                status_code=403, content={"detail": "Сертификат разрешён только для чтения базы знаний"}
            )

    if not settings.REQUIRE_MTLS:
        return await call_next(request)

    public_paths = {
        "/health",
        "/api/auth/public-key",
    }
    strict_security = os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes")
    if not strict_security:
        public_paths.update({"/docs", "/openapi.json", "/redoc"})
    if path in public_paths or request.method == "OPTIONS":
        return await call_next(request)

    try:
        cert_info = verify_mtls_client_certificate(request)
        request.state.mtls_cert_info = cert_info
    except HTTPException as exc:
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
    except Exception as exc:
        log_warning("Security", f"Сбой проверки mTLS ({type(exc).__name__})")
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": "mTLS verification failed"},
        )

    return await call_next(request)


# Подключение роутера защищенного приема документов RAG (Zero-Trust PKI)
app.include_router(upload_router)
app.include_router(registry_router)
app.include_router(dashboard_router)
app.include_router(admin_device_renewal_router)
app.include_router(auth_router)
app.include_router(two_factor_router)
app.include_router(audit_router)
app.include_router(agent_requests_router)


@app.get("/health")
async def health_check():
    return {"status": "ok"}
