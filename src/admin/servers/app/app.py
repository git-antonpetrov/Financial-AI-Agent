"""Точка входа административного API: сборка FastAPI, middleware, lifespan и подключение роутеров."""

import asyncio
import os
from contextlib import asynccontextmanager

# pyrefly: ignore [missing-import]
import redis
import urllib3
from fastapi import FastAPI, HTTPException, Request, status

# pyrefly: ignore [missing-import]
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from minio import Minio

from src.admin.servers.app.db import crud as crud
from src.admin.servers.app.db import schemas as schemas
from src.admin.servers.app.db.database import (
    Base,
    async_session,
    engine,
    get_db as get_db,
    grant_vector_access,
    validate_database_env,
)
from src.admin.servers.app.device_renewal import router as admin_device_renewal_router
from src.admin.servers.app.routers.agent_requests import router as agent_requests_router
from src.admin.servers.app.routers.audit import router as audit_router
from src.admin.servers.app.routers.auth import (
    USER_ROLE_MAPPING as USER_ROLE_MAPPING,
    _in_memory_login_failures as _in_memory_login_failures,
    _in_memory_rate_limits as _in_memory_rate_limits,
    get_client_ip as get_client_ip,
    router as auth_router,
)
from src.admin.servers.app.routers.dashboard import router as dashboard_router
from src.admin.servers.app.routers.document_registry import router as registry_router
from src.admin.servers.app.routers.document_upload import UPLOAD_BUCKET, router as upload_router
from src.admin.servers.app.routers.documents_tools import (
    extract_json_from_llm as extract_json_from_llm,
    llm_analyze as llm_analyze,
    llm_find_repealed as llm_find_repealed,
    router as documents_tools_router,
)
from src.admin.servers.app.routers.rag_documents import router as rag_router
from src.admin.servers.app.routers.rag_search import is_rag_read, router as rag_search_router
from src.admin.servers.app.routers.two_factor import (
    check_totp_enrolled as check_totp_enrolled,
    router as two_factor_router,
)
from src.admin.servers.app.security import (
    VALID_ADMIN_USERS as VALID_ADMIN_USERS,
    parse_mtls_client_certificate,
    rag_client_fingerprint,
    run_revocation_listener,
    settings,
    verify_mtls_client_certificate,
)
from src.common.llm import default_llm_client as default_llm_client
from src.common.logging import log_info, log_warning
from src.common.security.domain_validation import (
    DEFAULT_ADMIN_DOMAIN as DEFAULT_ADMIN_DOMAIN,
    DEFAULT_ADMIN_LOCAL_DOMAIN as DEFAULT_ADMIN_LOCAL_DOMAIN,
    build_service_cors_origins,
)
from src.common.storage.redis_factory import redis_connection_kwargs

VALID_AGENTS = {"main", "bank", "invest", "digital"}
VALID_ACTIONS = {"upsert", "delete"}

# --- НАСТРОЙКА MINIO ---
MINIO_URL = os.getenv("MINIO_URL", "minio:9000")
MINIO_ACCESS_KEY = os.getenv("MINIO_ACCESS_KEY", "")
MINIO_SECRET_KEY = os.getenv("MINIO_SECRET_KEY", "")

minio_http_client = None
minio_ca = os.getenv("MINIO_SSL_CA_CERTS", "/certs/ca.crt")
if settings.MINIO_SECURE:
    if not minio_ca or not os.path.isfile(minio_ca):
        raise RuntimeError(f"TLS MinIO включён, но файл CA не найден: {minio_ca}")
    minio_http_client = urllib3.PoolManager(
        ca_certs=minio_ca,
        cert_reqs="CERT_REQUIRED",
    )

minio_client = Minio(
    MINIO_URL,
    access_key=MINIO_ACCESS_KEY,
    secret_key=MINIO_SECRET_KEY,
    secure=settings.MINIO_SECURE,
    http_client=minio_http_client,
)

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



@asynccontextmanager
async def lifespan(app: FastAPI):
    """Проверяет конфигурацию и готовит таблицы с правами индексатора до начала обработки запросов."""
    # Валидация обязательных настроек перед стартом сервера
    settings.validate_production_env()
    validate_database_env()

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
        await grant_vector_access(conn)
        log_info("Database", "Database tables created/verified")

    # Загрузка персистентных настроек безопасности из БД (если не заданы через .env)
    try:
        async with async_session() as db:
            persisted_totp = await crud.get_system_setting(db, "ADMIN_TOTP_SECRET")
            if persisted_totp and not settings.ADMIN_TOTP_SECRET:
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

    try:
        if redis_client:
            if hasattr(redis_client, "aclose"):
                await redis_client.aclose()
            elif hasattr(redis_client, "close"):
                res = redis_client.close()
                if asyncio.iscoroutine(res):
                    await res
            log_info("Redis", "Соединение с Redis успешно закрыто")
    except Exception as e:
        log_warning("Redis", f"Сбой при закрытии redis_client: {e}")


app = FastAPI(title="Financial MAS - Admin Server", version="1.0.0", lifespan=lifespan)

ADMIN_WEBVIEW_ORIGINS: tuple[str, ...] = (
    "http://localhost:8001",
    "http://localhost:5173",
    "tauri://localhost",
    "https://tauri.localhost",
    "http://tauri.localhost",
    "asset://localhost",
)


def build_cors_allowed_origins() -> list[str]:
    """Формирует список разрешённых CORS origin административного сервера.

    Сохраняет локальные WebView-ориджины, добавляет ``https://``-ориджины из
    ``ADMIN_DOMAIN`` и ``ADMIN_LOCAL_DOMAIN`` (с дефолтами при пустых значениях)
    и при наличии дополняет список валидированными origin из ``CORS_ALLOWED_ORIGINS``.

    Возвращает:
        Уникальный список разрешённых origin с сохранением порядка.

    Вызывает:
        ValueError: Обнаружен невалидный домен или небезопасный origin.
    """
    return build_service_cors_origins(webview_origins=ADMIN_WEBVIEW_ORIGINS)


# Ограничивает CORS списком origin, потому что клиент работает из WebView.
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
    if is_rag_read(request.method, path):
        return await call_next(request)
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
        "/api/v1/auth/public-key",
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
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": f"mTLS verification failed: {exc}"},
        )

    return await call_next(request)


# Подключение роутера защищенного приема документов RAG (Zero-Trust PKI)
app.include_router(rag_router)
app.include_router(rag_search_router)
app.include_router(upload_router)
app.include_router(registry_router)
app.include_router(dashboard_router)
app.include_router(admin_device_renewal_router)
app.include_router(auth_router)
app.include_router(two_factor_router)
app.include_router(audit_router)
app.include_router(agent_requests_router)
app.include_router(documents_tools_router)
for r in rag_router.routes:
    if r not in app.routes:
        app.routes.append(r)


@app.get("/health")
async def health_check():
    return {"status": "ok"}
