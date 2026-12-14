import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import threading
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime

import jwt
import urllib3

# pyrefly: ignore [missing-import]
import redis
from db import audit, crud, schemas
from db.database import Base, async_session, engine, get_db, grant_vector_access, validate_database_env
from minio import Minio
from security import (
    ROLE_DESCRIPTIONS,
    ROLE_PERMISSIONS,
    CurrentUser,
    Permission,
    Role,
    VALID_ADMIN_USERS,
    calculate_key_fingerprint,
    clear_pending_totp_secret,
    create_access_token,
    create_refresh_token,
    decode_access_token,
    generate_qr_svg,
    generate_totp_secret,
    get_current_admin,
    get_current_user,
    get_pending_totp_secret,
    get_totp_uri,
    is_agent_key_revoked_in_redis,
    oauth2_scheme,
    parse_mtls_client_certificate,
    rag_client_fingerprint,
    ReplayStoreUnavailable,
    record_admin_nonce_if_new,
    require_permission,
    revoke_agent_key_in_redis,
    revoke_certificate_in_redis,
    run_revocation_listener,
    set_pending_totp_secret,
    settings,
    unrevoke_agent_key_in_redis,
    verify_agent_jwt,
    verify_and_rotate_refresh_token,
    verify_mtls_client_certificate,
    verify_password,
    verify_totp_code,
)
from sqlalchemy.ext.asyncio import AsyncSession

from fastapi import (
    Body,
    Depends,
    FastAPI,
    Form,
    Header,
    HTTPException,
    Query,
    Request,
    status,
)

# pyrefly: ignore [missing-import]
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordRequestForm

try:
    from src.common.domain_validation import (
        DEFAULT_ADMIN_DOMAIN as DEFAULT_ADMIN_DOMAIN,
        DEFAULT_ADMIN_LOCAL_DOMAIN as DEFAULT_ADMIN_LOCAL_DOMAIN,
        build_service_cors_origins,
    )
    from src.common.llm import default_llm_client
    from src.common.llm.client import sanitize_llm_error_text
    from src.common.logger import log_error, log_info, log_success, log_warning
    from src.common.redis_factory import redis_connection_kwargs
except ImportError:
    from common.domain_validation import (
        DEFAULT_ADMIN_DOMAIN as DEFAULT_ADMIN_DOMAIN,
        DEFAULT_ADMIN_LOCAL_DOMAIN as DEFAULT_ADMIN_LOCAL_DOMAIN,
        build_service_cors_origins,
    )
    from common.llm import default_llm_client
    from common.llm.client import sanitize_llm_error_text
    from common.logger import log_error, log_info, log_success, log_warning
    from common.redis_factory import redis_connection_kwargs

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

USER_ROLE_MAPPING: dict[str, Role] = {
    "admin": Role.SUPERADMIN,
    "operator": Role.OPERATOR,
    "auditor": Role.AUDITOR,
}


# --- НАСТРОЙКА LLM (через централизованный LLMClient) ---
RAG_DATA_MODEL_NAME = os.getenv("RAG_DATA_MODEL_NAME", "vertex_ai/gemini-4-hydrogen")
RAG_DATA_REASONING_EFFORT = os.getenv("RAG_DATA_REASONING_EFFORT", "low")


def _rag_completion_options(
    response_schema: type[schemas.LLMAnalyzeResponse | schemas.LLMRepealedResponse],
) -> dict[str, object]:
    """Возвращает параметры генерации, совместимые с выбранной моделью RAG."""
    if not RAG_DATA_MODEL_NAME.startswith("vertex_ai/gemini-4-"):
        return {"response_format": response_schema, "reasoning_effort": RAG_DATA_REASONING_EFFORT, "temperature": 0.0}

    thinking_level = RAG_DATA_REASONING_EFFORT.strip().upper()
    if thinking_level not in {"LOW", "MEDIUM", "HIGH", "XHIGH"}:
        raise ValueError("Для Gemini 4 настройка RAG_DATA_REASONING_EFFORT должна быть low, medium, high или xhigh.")

    # Каталог LiteLLM 1.83.7 не распознаёт поддержку reasoning_effort и response_format у Gemini 4.
    return {
        "extra_body": {
            "generationConfig": {
                "thinkingConfig": {"thinkingLevel": thinking_level},
                "responseMimeType": "application/json",
                "responseJsonSchema": response_schema.model_json_schema(),
            }
        }
    }


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Проверяет конфигурацию и готовит таблицы с правами индексатора до начала обработки запросов."""
    # Валидация обязательных настроек перед стартом сервера
    settings.validate_production_env()
    validate_database_env()

    # Инициализация бакетов MinIO
    if MINIO_ACCESS_KEY and MINIO_SECRET_KEY:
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
try:
    from routers.rag_search import is_rag_read, router as rag_search_router
except ImportError:
    from .routers.rag_search import is_rag_read, router as rag_search_router


@app.middleware("http")
async def mtls_enforcement_middleware(request: Request, call_next):
    """
    Глобально обеспечивает взаимную TLS-аутентификацию (mTLS) при REQUIRE_MTLS=true.
    Проверяет валидность и статус отзыва клиентского сертификата для всех непубличных эндпоинтов.
    """
    path = request.url.path
    if is_rag_read(request.method, path):
        return await call_next(request)
    rag_pin = rag_client_fingerprint()
    if rag_pin:
        cert_info = parse_mtls_client_certificate(request)
        if (cert_info.get("fingerprint") or "").lower() == rag_pin:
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
try:
    from routers.rag_documents import router as rag_router
except ImportError:
    try:
        from .routers.rag_documents import router as rag_router
    except ImportError:
        from src.admin_server.fastapi.routers.rag_documents import router as rag_router

app.include_router(rag_router)
app.include_router(rag_search_router)
if __package__:
    from .routers.dashboard import router as dashboard_router
    from .admin_device_renewal import router as admin_device_renewal_router
else:
    from routers.dashboard import router as dashboard_router
    from admin_device_renewal import router as admin_device_renewal_router

app.include_router(dashboard_router)
app.include_router(admin_device_renewal_router)
for r in rag_router.routes:
    if r not in app.routes:
        app.routes.append(r)


@app.get("/health")
async def health_check():
    return {"status": "ok"}


@app.get("/api/auth/public-key")
@app.get("/api/v1/auth/public-key")
async def get_server_public_key():
    """Возвращает публичный ключ и сертификат сервера для проверки подписей квитанций."""
    return {
        "algorithm": settings.ALGORITHM,
        "public_key": settings.PUBLIC_KEY,
        "certificate": settings.SERVER_CERT or None,
        "fingerprint": calculate_key_fingerprint(settings.PUBLIC_KEY),
    }


def get_client_ip(request: Request) -> str:
    """
    Извлекает реальный IP-адрес клиента с защитой от спуфинга X-Forwarded-For.
    За обратным прокси Caddy доверенный IP клиента добавляется в конец списка X-Forwarded-For.
    """
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        ips = [ip.strip() for ip in forwarded.split(",") if ip.strip()]
        if ips:
            candidate = ips[-1]
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                pass
    if request.client and request.client.host:
        try:
            ipaddress.ip_address(request.client.host)
            return request.client.host
        except ValueError:
            pass
    return "127.0.0.1"


_in_memory_rate_limits: dict[str, list[float]] = {}
_rate_limit_lock = threading.Lock()
_in_memory_login_failures: dict[str, list[float]] = {}
_login_failure_lock = threading.Lock()
_LOGIN_FAILURE_WINDOW_SECONDS = 300
_LOGIN_FAILURE_LIMIT = 5
_in_memory_totp_replays: dict[str, float] = {}
_totp_replay_lock = threading.Lock()


def check_rate_limit(key: str, max_requests: int = 15, window_seconds: int = 60) -> bool:
    """
    Проверяет лимит запросов через Redis с отказоустойчивым in-memory fallback (SEC-24).
    Возвращает True если лимит не превышен, False если превышен (защита от brute-force).
    """
    now = time.time()
    if redis_client:
        try:
            current = redis_client.incr(key)
            if current == 1:
                redis_client.expire(key, window_seconds)
            elif hasattr(redis_client, "ttl") and callable(redis_client.ttl) and redis_client.ttl(key) == -1:
                redis_client.expire(key, window_seconds)
            return current <= max_requests
        except Exception as e:
            log_warning(
                "RateLimit",
                f"Redis недоступен для rate limiting ({e}), переключение на in-memory fallback",
            )

    # In-memory fallback: скользящее окно (Fail-Secure вместо Fail-Open)
    with _rate_limit_lock:
        timestamps = _in_memory_rate_limits.get(key, [])
        valid_ts = [t for t in timestamps if now - t < window_seconds]
        if len(valid_ts) >= max_requests:
            _in_memory_rate_limits[key] = valid_ts
            return False
        valid_ts.append(now)
        _in_memory_rate_limits[key] = valid_ts
        return True


def _memory_login_failure_count(key: str, now: float) -> int:
    """Считает недавние неудачные входы в памяти процесса.

    Аргументы:
        key: Ключ адреса клиента.
        now: Текущее время в секундах.

    Возвращает:
        Число попыток внутри окна блокировки.
    """
    with _login_failure_lock:
        stamps = [
            stamp
            for stamp in _in_memory_login_failures.get(key, [])
            if now - stamp < _LOGIN_FAILURE_WINDOW_SECONDS
        ]
        _in_memory_login_failures[key] = stamps
        return len(stamps)


def _memory_record_login_failure(key: str, now: float) -> int:
    """Запоминает неудачный вход, когда Redis не ответил.

    Аргументы:
        key: Ключ адреса клиента.
        now: Текущее время в секундах.

    Возвращает:
        Число попыток после записи.
    """
    with _login_failure_lock:
        stamps = [
            stamp
            for stamp in _in_memory_login_failures.get(key, [])
            if now - stamp < _LOGIN_FAILURE_WINDOW_SECONDS
        ]
        stamps.append(now)
        _in_memory_login_failures[key] = stamps
        return len(stamps)


def _memory_clear_login_failures(key: str) -> None:
    """Синхронно очищает счётчик неудачных входов в памяти процесса."""
    with _login_failure_lock:
        _in_memory_login_failures.pop(key, None)


def _is_login_failure_blocked(failed_key: str) -> bool:
    """Проверяет превышение лимита неудачных попыток входа через Redis с in-memory fallback."""
    if redis_client:
        try:
            failed_count = int(redis_client.get(failed_key) or 0)
            return failed_count >= _LOGIN_FAILURE_LIMIT
        except Exception as e:
            log_warning("RateLimit", f"Failed to check failed attempts in Redis: {e}")
    return _memory_login_failure_count(failed_key, time.time()) >= _LOGIN_FAILURE_LIMIT


def _record_login_failure(failed_key: str) -> None:
    """Фиксирует неудачную попытку входа в Redis или потокобезопасном in-memory хранилище."""
    if redis_client:
        try:
            curr = redis_client.incr(failed_key)
            if curr == 1:
                redis_client.expire(failed_key, _LOGIN_FAILURE_WINDOW_SECONDS)
            return
        except Exception as e:
            log_warning("RateLimit", f"Failed to increment failed attempts in Redis: {e}")
    _memory_record_login_failure(failed_key, time.time())


def _clear_login_failures(failed_key: str) -> None:
    """Сбрасывает счётчик неудачных попыток входа в Redis и локальном кэше процесса."""
    _memory_clear_login_failures(failed_key)
    if redis_client:
        try:
            redis_client.delete(failed_key)
        except Exception:
            pass


def check_and_record_totp_replay(username: str, totp_code: str, window_seconds: int = 90) -> bool:
    """
    Атомарно проверяет и регистрирует одноразовый TOTP код (защита от Replay Attack и TOCTOU гонок).
    Возвращает True если код уникален и успешно зафиксирован, False если код уже был использован.
    """
    normalized_user = (username or "admin").strip().lower()
    replay_key = f"totp_used:{normalized_user}:{totp_code}"
    now = time.time()
    if redis_client:
        try:
            # Атомарный SET c NX=True и EX=window_seconds исключает состояние гонки (TOCTOU)
            acquired = redis_client.set(replay_key, "used", nx=True, ex=window_seconds)
            return bool(acquired)
        except Exception as e:
            log_warning("Auth", f"Redis недоступен для TOTP replay check ({e})")
            if os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes"):
                raise ReplayStoreUnavailable("Проверка TOTP недоступна") from e

    if not redis_client and os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes"):
        raise ReplayStoreUnavailable("Проверка TOTP недоступна")

    # In-memory fallback с потокобезопасной блокировкой
    with _totp_replay_lock:
        # Очистка устаревших записей
        expired_keys = [k for k, exp in _in_memory_totp_replays.items() if exp < now]
        for k in expired_keys:
            _in_memory_totp_replays.pop(k, None)

        if replay_key in _in_memory_totp_replays:
            return False
        _in_memory_totp_replays[replay_key] = now + window_seconds
        return True


# --- МАРШРУТЫ: АВТОРИЗАЦИЯ ---
@app.post("/login", response_model=schemas.TokenResponse)
async def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    otp_code: str | None = Form(default=None),
    x_otp_code: str | None = Header(default=None, alias="X-OTP-Code"),
    db: AsyncSession = Depends(get_db),
):
    """Выполняет двухфакторную аутентификацию администратора с выдачей пары JWT-токенов."""
    client_ip = get_client_ip(request)
    origin = request.headers.get("origin")
    log_info("Auth", f"Запрос на логин, IP: {client_ip}, Origin: {origin}")

    # Защита от DoS/bcrypt CPU exhaustion: не более 15 обращений к /login в минуту с одного IP
    if not check_rate_limit(f"ratelimit:login:{client_ip}", max_requests=15, window_seconds=60):
        log_warning("Auth", f"Rate limit exceeded for login from IP: {client_ip}")
        await audit.log_audit_event(
            db,
            actor=form_data.username,
            action="AUTH_RATELIMIT_EXCEEDED",
            status="WARNING",
            actor_ip=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please try again later.",
        )

    # Защита от подбора пароля: не более 5 неудачных попыток в течение 5 минут
    failed_key = f"ratelimit:login_failed:{client_ip}"
    if _is_login_failure_blocked(failed_key):
        log_warning("Auth", f"Account lockout: IP {client_ip} has 5+ failed login attempts")
        await audit.log_audit_event(
            db,
            actor=form_data.username,
            action="AUTH_LOCKOUT",
            status="WARNING",
            actor_ip=client_ip,
            details="Account lockout (5+ failed attempts)",
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. IP temporarily blocked for 5 minutes.",
        )

    matched_user = next(
        (u for u in VALID_ADMIN_USERS if secrets.compare_digest(form_data.username, u)),
        None,
    )
    if not matched_user:
        _record_login_failure(failed_key)
        log_warning(
            "Auth",
            f"Failed login attempt for user: {form_data.username} from IP: {client_ip}",
        )
        await audit.log_audit_event(
            db,
            actor=form_data.username,
            action="AUTH_LOGIN_FAILED",
            status="FAILURE",
            actor_ip=client_ip,
            details="Unknown username",
        )
        raise HTTPException(status_code=400, detail="Incorrect username or password")

    normalized_user = matched_user.lower()
    expected_hash = settings.get_password_hash_for_user(matched_user)
    if not expected_hash:
        log_error("Auth", f"Server not configured: password hash missing for user {matched_user}")
        raise HTTPException(status_code=500, detail="Server not configured: password hash missing")

    if not verify_password(form_data.password, expected_hash):
        _record_login_failure(failed_key)
        log_warning("Auth", f"Failed login attempt (bad password) from IP: {client_ip}")
        await audit.log_audit_event(
            db,
            actor=matched_user,
            action="AUTH_LOGIN_FAILED",
            status="FAILURE",
            actor_ip=client_ip,
            details="Incorrect password",
        )
        raise HTTPException(status_code=400, detail="Incorrect username or password")

    # ВТОРОЙ ФАКТОР: Проверка одноразового TOTP-кода (RFC 6238)
    totp_code = (otp_code or x_otp_code or "").strip()
    pending_secret = get_pending_totp_secret(normalized_user, redis_conn=redis_client)
    is_2fa_required = settings.is_2fa_enabled()

    if is_2fa_required or totp_code:
        if not totp_code:
            log_warning("Auth", f"Login attempt without required 2FA code from IP: {client_ip}")
            await audit.log_audit_event(
                db,
                actor=matched_user,
                action="AUTH_2FA_REQUIRED",
                status="WARNING",
                actor_ip=client_ip,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="2FA code required",
                headers={"WWW-Authenticate": "Bearer", "X-2FA-Required": "true"},
            )

        totp_setting_key = _totp_setting_key(normalized_user)
        try:
            stored_secret = await crud.get_system_setting(db, totp_setting_key)
        except Exception:
            stored_secret = None
        if normalized_user == "admin":
            existing_secret = settings.ADMIN_TOTP_SECRET or stored_secret
        else:
            env_secret = os.getenv(totp_setting_key, "").strip()
            existing_secret = stored_secret or env_secret

        # При активной привязке/восстановлении новый pending_secret имеет приоритет над старым секретом.
        used_pending_secret = False
        if pending_secret and verify_totp_code(pending_secret, totp_code):
            used_pending_secret = True
        elif not (existing_secret and verify_totp_code(existing_secret, totp_code)):
            _record_login_failure(failed_key)
            log_warning("Auth", f"Failed login attempt (bad 2FA TOTP code) from IP: {client_ip}")
            await audit.log_audit_event(
                db,
                actor=matched_user,
                action="AUTH_2FA_FAILED",
                status="FAILURE",
                actor_ip=client_ip,
                details="Invalid 2FA TOTP code",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid 2FA TOTP code",
                headers={"WWW-Authenticate": "Bearer"},
            )

        try:
            totp_is_fresh = check_and_record_totp_replay(
                normalized_user, totp_code, window_seconds=90
            )
        except ReplayStoreUnavailable as replay_error:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Проверка TOTP недоступна",
            ) from replay_error
        if not totp_is_fresh:
            masked_otp = f"{totp_code[:2]}****" if len(totp_code) >= 2 else "******"
            log_warning(
                "Auth",
                f"Replay attack detected: TOTP code {masked_otp} reused from IP: {client_ip}",
            )
            await audit.log_audit_event(
                db,
                actor=matched_user,
                action="AUTH_2FA_REPLAY_ATTACK",
                status="FAILURE",
                actor_ip=client_ip,
                details=f"Replayed TOTP: {masked_otp}",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="TOTP code has already been used. Please wait for the next code.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        # Если подтверждён новый секрет онбординга или восстановления, сохраняем его и инвалидируем pending.
        if used_pending_secret and pending_secret:
            # Персистентное сохранение в зашифрованное хранилище БД (AES-256-GCM)
            try:
                await crud.set_system_setting(
                    db,
                    key=totp_setting_key,
                    value=pending_secret,
                    description="Admin TOTP 2FA secret (AES-256-GCM encrypted)",
                )
            except Exception as e:
                log_warning("Auth", f"Не удалось сохранить 2FA секрет в БД: {e}")
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Не удалось сохранить секрет 2FA",
                ) from e
            if normalized_user == "admin":
                settings.ADMIN_TOTP_SECRET = pending_secret
            clear_pending_totp_secret(normalized_user, redis_conn=redis_client)
            await audit.log_audit_event(
                db,
                actor=matched_user,
                action="AUTH_2FA_ONBOARDED_PERSISTED",
                status="SUCCESS",
                actor_ip=client_ip,
                details="2FA successfully onboarded and persisted to encrypted storage",
            )

        # Отмечает завершение привязки 2FA в Redis по нормализованному имени пользователя
        if redis_client:
            try:
                redis_client.set(f"auth:totp_enrolled:{normalized_user}", "1")
            except Exception:
                pass

    # Сбрасывает счетчик неудачных попыток при успешной авторизации
    _clear_login_failures(failed_key)

    # Определение роли пользователя согласно ролевой матрице RBAC
    user_role = USER_ROLE_MAPPING.get(matched_user, Role.OPERATOR)

    auth_methods = ["pwd", "otp"] if totp_code else ["pwd"]
    auth_claims = {"sub": matched_user, "amr": auth_methods}
    access_token = create_access_token(data=auth_claims, role=user_role)
    refresh_token = create_refresh_token(data=auth_claims, role=user_role)
    log_success(
        "Auth",
        f"Successful login with 2FA verification from IP: {client_ip}, role: {user_role.value}",
    )
    await audit.log_audit_event(
        db,
        actor=matched_user,
        action="AUTH_LOGIN_SUCCESS",
        status="SUCCESS",
        actor_ip=client_ip,
        details={"role": user_role.value},
    )
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "refresh_token": refresh_token,
        "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    }


@app.get("/api/auth/me", response_model=schemas.CurrentUserResponse)
async def get_current_user_profile(
    current_user: CurrentUser = Depends(get_current_user),
):
    """Возвращает профиль текущего авторизованного пользователя, его роль и список разрешений."""
    return schemas.CurrentUserResponse(
        username=current_user.username,
        role=current_user.role.value,
        permissions=sorted([p.value for p in current_user.permissions]),
    )


@app.get("/api/auth/roles", response_model=schemas.RoleMatrixResponse)
async def get_role_matrix(current_user: CurrentUser = Depends(get_current_user)):
    """Возвращает матрицу доступных ролей и всех назначенных им разрешений."""
    roles_info = [
        schemas.RoleInfoResponse(
            role=r.value,
            description=ROLE_DESCRIPTIONS.get(r, ""),
            permissions=sorted([p.value for p in ROLE_PERMISSIONS.get(r, set())]),
        )
        for r in Role
    ]
    return schemas.RoleMatrixResponse(roles=roles_info, all_permissions=sorted([p.value for p in Permission]))


def _totp_setting_key(username: str) -> str:
    """Возвращает единый ключ хранения TOTP-секрета пользователя в настройках."""
    normalized = (username or "admin").strip()
    return "ADMIN_TOTP_SECRET" if normalized.lower() == "admin" else f"{normalized.upper()}_TOTP_SECRET"


async def check_totp_enrolled(db: AsyncSession, username: str = "admin") -> bool:
    """Проверяет, завершена ли первичная привязка 2FA хотя бы одним успешным входом."""
    normalized_user = (username or "admin").strip().lower()
    if redis_client:
        try:
            val = redis_client.get(f"auth:totp_enrolled:{normalized_user}")
            if val is not None:
                return str(val) == "1"
        except Exception:
            pass
    setting_key = _totp_setting_key(normalized_user)
    try:
        db_secret = await crud.get_system_setting(db, setting_key)
        if db_secret:
            if redis_client:
                try:
                    redis_client.set(f"auth:totp_enrolled:{normalized_user}", "1")
                except Exception:
                    pass
            return True
    except Exception:
        pass
    if normalized_user != "admin":
        if os.getenv(setting_key, "").strip():
            return True
        return False
    try:
        from db.models import AuditLog
        from sqlalchemy import select

        res = await db.execute(
            select(AuditLog.id)
            .where(AuditLog.action.in_(["AUTH_LOGIN_SUCCESS", "AUTH_2FA_ONBOARDED_PERSISTED"]))
            .limit(1)
        )
        has_login = res.scalar_one_or_none() is not None
        if has_login and redis_client:
            try:
                redis_client.set("auth:totp_enrolled:admin", "1")
            except Exception:
                pass
        return has_login
    except Exception:
        pass
    return False


@app.get("/api/auth/2fa/status")
async def get_2fa_status(db: AsyncSession = Depends(get_db), username: str = "admin"):
    """Возвращает статус активности обязательной двухфакторной аутентификации 2FA."""
    target_user = username if isinstance(username, str) and username.strip() else "admin"
    enrolled = await check_totp_enrolled(db, username=target_user)
    return {
        "enabled": settings.is_2fa_enabled(),
        "enrolled": enrolled,
        "method": "TOTP_RFC_6238" if settings.is_2fa_enabled() else "none",
    }


@app.post("/api/auth/2fa/pair", response_model=schemas.TwoFactorPairResponse)
async def pair_2fa(
    request: Request,
    payload: schemas.TwoFactorPairRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Эндпоинт первоначальной настройки и привязки 2FA аутентификатора из десктопного клиента.
    Требует корректный мастер-пароль администратора.
    Разрешен, если 2FA еще не была подтверждена (initial enrollment)
    ЛИБО если передан валидный токен восстановления / bootstrap-токен.
    Защищен ограничением частоты запросов (rate limiting) и аудитом.
    """
    client_ip = get_client_ip(request)
    failed_key = f"ratelimit:login_failed:{client_ip}"
    if not check_rate_limit(f"2fa_pair:{client_ip}", max_requests=10, window_seconds=60):
        log_warning("Auth", f"Too many 2FA pair attempts from IP: {client_ip} (In-Memory)")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Please try again later.",
        )

    # Единая защита от брутфорса через Redis с потокобезопасным in-memory fallback
    if _is_login_failure_blocked(failed_key):
        log_warning(
            "Auth",
            f"Too many failed login/2fa-pair attempts from IP: {client_ip}",
        )
        await audit.log_audit_event(
            db,
            actor=payload.username,
            action="AUTH_RATE_LIMIT_BLOCKED",
            status="FAILURE",
            actor_ip=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed attempts. Please try again later.",
        )

    matched_user = next(
        (u for u in VALID_ADMIN_USERS if secrets.compare_digest(payload.username, u)),
        None,
    )
    if not matched_user:
        _record_login_failure(failed_key)
        log_warning(
            "Auth",
            f"Failed 2FA pair attempt for user: {payload.username} from IP: {client_ip}",
        )
        await audit.log_audit_event(
            db,
            actor=payload.username,
            action="AUTH_2FA_PAIR_FAILED",
            status="FAILURE",
            actor_ip=client_ip,
            details="Unknown username",
        )
        raise HTTPException(status_code=400, detail="Incorrect username or password")

    normalized_user = matched_user.lower()
    expected_hash = settings.get_password_hash_for_user(matched_user)
    if not expected_hash:
        log_error("Auth", f"User {matched_user} has no password configured")
        raise HTTPException(status_code=400, detail="Incorrect username or password")

    if not verify_password(payload.password, expected_hash):
        _record_login_failure(failed_key)
        log_warning("Auth", f"Failed 2FA pair attempt (bad password) from IP: {client_ip}")
        await audit.log_audit_event(
            db,
            actor=matched_user,
            action="AUTH_2FA_PAIR_FAILED",
            status="FAILURE",
            actor_ip=client_ip,
            details="Incorrect password",
        )
        raise HTTPException(status_code=400, detail="Incorrect username or password")

    is_enrolled = await check_totp_enrolled(db, username=normalized_user)

    # Проверка recovery / bootstrap токена администратора (полная изоляция от токенов агентов)
    expected_setup_token = os.getenv("ADMIN_SETUP_TOKEN", "").strip()
    supplied_setup_token = (payload.setup_token or "").strip()
    has_valid_setup_token = bool(
        supplied_setup_token
        and expected_setup_token
        and secrets.compare_digest(supplied_setup_token, expected_setup_token)
    )

    if is_enrolled and not has_valid_setup_token:
        if supplied_setup_token:
            _record_login_failure(failed_key)
        log_warning("Auth", f"2FA pair request rejected: already enrolled for IP: {client_ip}")
        await audit.log_audit_event(
            db,
            actor=matched_user,
            action="AUTH_2FA_PAIR_REJECTED",
            status="FAILURE",
            actor_ip=client_ip,
            details="2FA already enrolled",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "2FA is already enrolled. Please log in using your authenticator code, or use a recovery setup token."
            ),
        )

    # Сбрасывает счетчик неудачных попыток только после прохождения пароля и проверки допуска.
    _clear_login_failures(failed_key)

    # 1. Если это супер-администратор и ADMIN_TOTP_SECRET уже настроен:
    #    - Отдаёт настроенный постоянный секрет супер-администратора.
    # 2. Для оператора, аудитора или при первом онбординге:
    #    - Генерирует новый персональный 160-битный секрет и сохраняет его в pending до подтверждения кодом.
    if settings.ADMIN_TOTP_SECRET and normalized_user == "admin":
        secret = settings.ADMIN_TOTP_SECRET
    else:
        secret = generate_totp_secret()
        set_pending_totp_secret(normalized_user, secret, ttl_seconds=300, redis_conn=redis_client)

    uri = get_totp_uri(secret, username=matched_user)
    qr_svg = generate_qr_svg(uri)

    await audit.log_audit_event(
        db,
        actor=matched_user,
        action="AUTH_2FA_PAIR_PROVISIONED",
        status="SUCCESS",
        actor_ip=client_ip,
        details={"issuer": "Financial-AI-Agent", "initial_enrollment": not is_enrolled},
    )

    return schemas.TwoFactorPairResponse(
        status="ok",
        secret=secret,
        provisioning_uri=uri,
        qr_svg=qr_svg,
        issuer="Financial-AI-Agent",
        is_enrolled=is_enrolled,
    )


@app.get("/api/auth/2fa/setup")
async def get_2fa_setup(
    current_admin: CurrentUser = Depends(require_permission(Permission.SECURITY_MANAGE)),
):
    """Возвращает данные подключения 2FA (секрет, URI, SVG QR-код) для текущего или нового ключа."""
    secret = settings.ADMIN_TOTP_SECRET or generate_totp_secret()
    uri = get_totp_uri(secret, username=current_admin.username)
    qr_svg = generate_qr_svg(uri)
    return {
        "secret": secret,
        "provisioning_uri": uri,
        "issuer": "Financial-AI-Agent",
        "qr_svg": qr_svg,
        "is_configured": bool(settings.ADMIN_TOTP_SECRET),
    }


@app.post("/api/auth/2fa/setup")
async def setup_2fa(
    current_admin: CurrentUser = Depends(require_permission(Permission.SECURITY_MANAGE)),
):
    """Генерирует новый секрет TOTP, URI и SVG QR-код для перенастройки приложения аутентификации."""
    new_secret = generate_totp_secret()
    uri = get_totp_uri(new_secret, username=current_admin.username)
    qr_svg = generate_qr_svg(uri)
    return {
        "secret": new_secret,
        "provisioning_uri": uri,
        "issuer": "Financial-AI-Agent",
        "qr_svg": qr_svg,
        "is_configured": False,
    }


@app.post("/api/auth/2fa/verify-test")
async def verify_2fa_test(
    code: str = Form(...),
    secret: str | None = Form(default=None),
    current_admin: CurrentUser = Depends(require_permission(Permission.SECURITY_MANAGE)),
):
    """Проверяет одноразовый 6-значный код при привязке аутентификатора."""
    check_secret = (secret or "").strip() or settings.ADMIN_TOTP_SECRET
    if not check_secret:
        raise HTTPException(status_code=400, detail="No TOTP secret configured to verify")
    if not verify_totp_code(check_secret, code):
        raise HTTPException(status_code=400, detail="Invalid verification code")
    return {"status": "ok", "message": "2FA TOTP code verified successfully"}


@app.get("/api/auth/mtls/status")
async def get_mtls_status(cert_info: dict = Depends(verify_mtls_client_certificate)):
    """
    Возвращает информацию о текущем статусе проверки клиентского TLS-сертификата (mTLS).
    """
    return {
        "mtls_required": settings.REQUIRE_MTLS,
        "verified": cert_info["verified"],
        "is_present": cert_info["is_present"],
        "common_name": cert_info["common_name"],
        "subject": cert_info["subject"],
        "issuer": cert_info["issuer"],
        "serial": cert_info["serial"],
        "fingerprint": cert_info["fingerprint"],
        "raw_verify_status": cert_info["raw_verify_status"],
    }


@app.post("/api/auth/refresh", response_model=schemas.TokenResponse)
async def refresh_tokens(
    req: schemas.RefreshTokenRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Обновление пары access/refresh токенов по схеме Refresh Token Rotation (RTR).
    Старый refresh-токен немедленно инвалидируется в Redis.
    При попытке повторного использования возвращается 401 Unauthorized.
    """
    new_access, new_refresh = verify_and_rotate_refresh_token(req.refresh_token)
    await audit.log_audit_event(
        db,
        actor="admin",
        action="AUTH_TOKEN_REFRESH",
        status="SUCCESS",
        actor_ip=get_client_ip(request),
    )
    return {
        "access_token": new_access,
        "token_type": "bearer",
        "refresh_token": new_refresh,
        "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    }


@app.post("/api/auth/logout")
async def logout(
    request: Request,
    req: schemas.LogoutRequest | None = Body(default=None),
    token: str = Depends(oauth2_scheme),
    current_admin: str = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    """Отзывает токены и добавляет jti и токен доступа в чёрный список Redis."""
    from security import redis_blacklist

    if redis_blacklist is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Не удалось отозвать токен: хранилище отзыва недоступно",
        )
    try:
        now_ts = int(datetime.now(UTC).timestamp())
        payload = decode_access_token(token)
        jti = payload.get("jti")
        exp = payload.get("exp")
        ttl = max(1, exp - now_ts) if exp else settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60

        if jti:
            redis_blacklist.setex(f"blacklist:{jti}", ttl, "revoked")
        redis_blacklist.setex(f"blacklist:{token}", ttl, "revoked")

        if req and req.refresh_token:
            ref_payload = decode_access_token(req.refresh_token)
            ref_jti = ref_payload.get("jti")
            ref_exp = ref_payload.get("exp")
            ref_ttl = max(1, ref_exp - now_ts) if ref_exp else settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
            if ref_jti:
                redis_blacklist.setex(f"blacklist:{ref_jti}", ref_ttl, "revoked")
            redis_blacklist.setex(f"blacklist:{req.refresh_token}", ref_ttl, "revoked")
    except HTTPException:
        raise
    except Exception as e:
        log_error("Auth", f"Не удалось записать отзыв токена в Redis: {e!s}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Не удалось отозвать токен: хранилище отзыва недоступно",
        ) from e

    log_success("Auth", "Successful logout, token(s) revoked in Redis")
    await audit.log_audit_event(
        db,
        actor=current_admin,
        action="AUTH_LOGOUT",
        status="SUCCESS",
        actor_ip=get_client_ip(request),
    )
    return {"status": "ok", "message": "Token revoked successfully"}


@app.get("/api/config/contentai", response_model=schemas.ContentAiConfigResponse)
async def get_contentai_config(
    current_admin: CurrentUser = Depends(require_permission(Permission.DOCUMENTS_READ)),
):
    """Возвращает учетные данные сервиса Content AI для локального sidecar клиента."""
    return schemas.ContentAiConfigResponse(
        username=os.getenv("CONTENTAI_USERNAME", ""),
        password="********",
        api_uri=os.getenv("CONTENT_AI_API_URI", ""),
    )


# --- МАРШРУТЫ: ПРОВЕРКА ДОКУМЕНТОВ ---
@app.post("/api/documents/check/md5", response_model=schemas.CheckHashResponse)
async def check_md5(
    req: schemas.CheckHashRequest,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.DOCUMENTS_READ)),
):
    log_info("Check MD5", f"Checking hash for file: {req.filename}")
    status_str = await crud.check_md5(db, req.file_hash, req.filename, req.agent_name)
    return schemas.CheckHashResponse(status=status_str)


@app.post("/api/documents/check/date", response_model=schemas.CheckDateResponse)
async def check_date(
    req: schemas.CheckDateRequest,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.DOCUMENTS_READ)),
):
    log_info("Check Date", f"Checking date for system_name: {req.system_name}")
    status_str = await crud.check_date_version(
        db, req.system_name, req.short_name, req.file_hash, req.filename, req.agent_name
    )
    return schemas.CheckDateResponse(status=status_str)


# --- МАРШРУТЫ: ЗАЯВКИ АГЕНТОВ ---
@app.get("/api/agent-requests", response_model=list[schemas.AgentRequestResponse])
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
    Возвращает список заявок от агентов с поддержкой пагинации через skip и limit.
    """
    requests = await crud.get_agent_requests(db, skip=skip, limit=limit)
    return requests


@app.post("/api/agents/register", response_model=schemas.AgentRegisterResponse)
async def register_agent(
    req: schemas.AgentRegisterRequest,
    x_bootstrap_token: str = Header(...),
    db: AsyncSession = Depends(get_db),
):
    """
    Регистрация или плановая ротация публичного ключа агента. Защищено Bootstrap-токеном.
    """
    expected_token = settings.get_bootstrap_token(req.agent_name)
    if not expected_token or not secrets.compare_digest(x_bootstrap_token, expected_token):
        log_warning("Agent Registration", f"Invalid bootstrap token for {req.agent_name}")
        raise HTTPException(status_code=403, detail="Invalid bootstrap token")

    try:
        await crud.register_agent(db, req.agent_name, req.public_key)
    except ValueError as e:
        log_warning("Agent Registration", str(e))
        raise HTTPException(status_code=409, detail=str(e))

    log_success(
        "Agent Registration",
        f"Agent {req.agent_name} registered/rotated successfully with public key",
    )
    return schemas.AgentRegisterResponse(status="success", message="Public key registered/rotated successfully")


@app.post("/api/agents/rotate", response_model=schemas.AgentActionResponse)
async def rotate_agent_key_endpoint(
    req: schemas.AgentRotateKeyRequest,
    x_bootstrap_token: str = Header(...),
    db: AsyncSession = Depends(get_db),
):
    """
    Эндпоинт плановой ротации ключа со стороны агента (с валидацией bootstrap-токена).
    """
    expected_token = settings.get_bootstrap_token(req.agent_name)
    if not expected_token or not secrets.compare_digest(x_bootstrap_token, expected_token):
        log_warning("Agent Key Rotation", f"Invalid bootstrap token for {req.agent_name}")
        raise HTTPException(status_code=403, detail="Invalid bootstrap token")

    try:
        _, new_key = await crud.rotate_agent_key(db, req.agent_name, req.new_public_key, req.ttl_days or 1)
    except ValueError as e:
        log_warning("Agent Key Rotation", str(e))
        raise HTTPException(status_code=400, detail=str(e))

    log_success(
        "Agent Key Rotation",
        f"Successfully rotated key for {req.agent_name}, new kid: {new_key.kid}",
    )
    return schemas.AgentActionResponse(
        status="success",
        message="Agent key rotated successfully",
        agent_name=req.agent_name,
        key_id=new_key.kid,
    )


# --- АДМИНИСТРАТИВНОЕ УПРАВЛЕНИЕ КЛЮЧАМИ И ЖИЗНЕННЫМ ЦИКЛОМ АГЕНТОВ ---
@app.get("/api/agents", response_model=list[schemas.AgentDetailResponse])
async def list_agents(
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.AGENTS_READ)),
):
    """Возвращает список всех зарегистрированных агентов с полной историей ключей и статусами."""
    agents = await crud.list_all_agents(db)
    response = []
    for a in agents:
        keys_info = []
        active_kid = None
        for k in a.keys:
            if k.status == "active" and not k.is_revoked:
                active_kid = k.kid
            keys_info.append(
                schemas.AgentKeyInfo(
                    kid=k.kid,
                    status=k.status,
                    is_revoked=k.is_revoked,
                    revocation_reason=k.revocation_reason,
                    created_at=k.created_at,
                    expires_at=k.expires_at,
                    revoked_at=k.revoked_at,
                    fingerprint=calculate_key_fingerprint(k.public_key),
                )
            )
        response.append(
            schemas.AgentDetailResponse(
                id=a.id,
                name=a.name,
                status=a.status,
                registered_at=a.registered_at,
                active_key_id=active_kid,
                keys=keys_info,
            )
        )
    return response


@app.get("/api/agents/{agent_name}/keys", response_model=list[schemas.AgentKeyInfo])
async def get_agent_keys(
    agent_name: str,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.AGENTS_READ)),
):
    """Возвращает историю ключей конкретного агента."""
    keys = await crud.list_agent_keys(db, agent_name)
    return [
        schemas.AgentKeyInfo(
            kid=k.kid,
            status=k.status,
            is_revoked=k.is_revoked,
            revocation_reason=k.revocation_reason,
            created_at=k.created_at,
            expires_at=k.expires_at,
            revoked_at=k.revoked_at,
            fingerprint=calculate_key_fingerprint(k.public_key),
        )
        for k in keys
    ]


@app.post("/api/agents/{agent_name}/rotate", response_model=schemas.AgentActionResponse)
async def admin_rotate_agent_key(
    agent_name: str,
    req: schemas.AgentRotateKeyRequest,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.KEYS_ROTATE)),
):
    """Административная принудительная ротация открытого ключа агента."""
    if agent_name != req.agent_name:
        raise HTTPException(status_code=400, detail="Path agent_name does not match request body")
    try:
        _, new_key = await crud.rotate_agent_key(db, agent_name, req.new_public_key, req.ttl_days or 1)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    log_success(
        "Admin Agent Key",
        f"Admin {current_admin} rotated key for {agent_name}, new kid: {new_key.kid}",
    )
    await audit.log_audit_event(
        db,
        actor=current_admin,
        action="KEY_ROTATED",
        status="SUCCESS",
        resource=f"agent:{agent_name}",
        details={"kid": new_key.kid, "ttl_days": req.ttl_days or 1},
    )
    return schemas.AgentActionResponse(
        status="success",
        message="Key rotated successfully by administrator",
        agent_name=agent_name,
        key_id=new_key.kid,
    )


@app.post("/api/agents/{agent_name}/revoke", response_model=schemas.AgentActionResponse)
async def admin_revoke_agent_key(
    agent_name: str,
    req: schemas.AgentRevokeKeyRequest,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.KEYS_REVOKE)),
):
    """Отзывает скомпрометированный ключ агента и записывает отзыв в Redis."""
    try:
        revoked_keys = await crud.revoke_agent_key(db, agent_name, req.kid, req.reason)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    for k in revoked_keys:
        revoke_agent_key_in_redis(agent_name, k.kid, redis_conn=redis_client)

    log_warning(
        "Admin Agent Key",
        f"Admin {current_admin} revoked {len(revoked_keys)} key(s) for agent {agent_name}, reason: {req.reason}",
    )
    await audit.log_audit_event(
        db,
        actor=current_admin,
        action="KEY_REVOKED",
        status="WARNING",
        resource=f"agent:{agent_name}",
        details={
            "kid": req.kid or "all",
            "revoked_count": len(revoked_keys),
            "reason": req.reason,
        },
    )
    return schemas.AgentActionResponse(
        status="success",
        message=f"Revoked {len(revoked_keys)} key(s) successfully",
        agent_name=agent_name,
        key_id=req.kid,
    )


@app.post("/api/certificates/revoke")
async def admin_revoke_certificate(
    req: schemas.CertificateRevokeRequest,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.SECURITY_MANAGE)),
):
    """Записывает мгновенный отзыв серийного номера в Redis.

    Повторный запуск PKI с тем же номером в ``REVOKE_SERIALS`` подписывает этот номер
    в ``ca.crl``. До этой публикации шлюз администратора уже отклоняет сертификат по Redis.

    Аргументы:
        req: Серийный номер, отпечаток и причина.
        db: Сессия журнала аудита.
        current_admin: Администратор с правом управления безопасностью.

    Возвращает:
        Статус записи отзыва.

    Вызывает:
        HTTPException: Redis не подтвердил запись.

    Побочные эффекты:
        Пишет ключи ``revoked:cert`` и событие аудита ``CERT_REVOKED``.
    """
    revoke_certificate_in_redis(
        serial=req.serial,
        fingerprint=req.fingerprint,
        reason=req.reason,
        redis_conn=redis_client,
    )
    await audit.log_audit_event(
        db,
        actor=current_admin,
        action="CERT_REVOKED",
        status="WARNING",
        resource=f"certificate:{req.serial}",
        details={"fingerprint": req.fingerprint, "reason": req.reason},
    )
    return {"status": "success", "serial": req.serial}


@app.post("/api/agents/{agent_name}/suspend", response_model=schemas.AgentActionResponse)
async def admin_suspend_agent(
    agent_name: str,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.AGENTS_MANAGE)),
):
    """Аварийная блокировка агента (Emergency Kill Switch) администратором."""
    try:
        await crud.suspend_agent(db, agent_name)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    revoke_agent_key_in_redis(agent_name, redis_conn=redis_client)
    log_warning("Admin Agent Key", f"Admin {current_admin} SUSPENDED agent {agent_name}")
    await audit.log_audit_event(
        db,
        actor=current_admin,
        action="AGENT_SUSPENDED",
        status="WARNING",
        resource=f"agent:{agent_name}",
        details="Emergency kill switch triggered",
    )
    return schemas.AgentActionResponse(
        status="success",
        message=f"Agent {agent_name} suspended successfully",
        agent_name=agent_name,
    )


@app.post("/api/agents/{agent_name}/reactivate", response_model=schemas.AgentActionResponse)
async def admin_reactivate_agent(
    agent_name: str,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.AGENTS_MANAGE)),
):
    """Разблокировка ранее приостановленного агента администратором."""
    try:
        await crud.reactivate_agent(db, agent_name)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    unrevoke_agent_key_in_redis(agent_name, redis_conn=redis_client)
    log_success("Admin Agent Key", f"Admin {current_admin} reactivated agent {agent_name}")
    await audit.log_audit_event(
        db,
        actor=current_admin,
        action="AGENT_REACTIVATED",
        status="SUCCESS",
        resource=f"agent:{agent_name}",
    )
    return schemas.AgentActionResponse(
        status="success",
        message=f"Agent {agent_name} reactivated successfully",
        agent_name=agent_name,
    )


@app.post("/api/agent_requests", response_model=schemas.AgentRequestResponse)
@app.post("/api/agent-requests", response_model=schemas.AgentRequestResponse)
async def create_agent_request(req: schemas.AgentRequestJWT, db: AsyncSession = Depends(get_db)):
    """Создаёт заявку на документ от агента.

    Проверяет агента, отзыв и блокировку в Redis и в базе, соответствие kid
    и подпись RS256.
    """
    try:
        unverified_headers = jwt.get_unverified_header(req.token)
        token_kid = unverified_headers.get("kid")
        # Извлечение имени агента из полезной нагрузки без обхода проверки подписи в jwt.decode
        payload_b64 = req.token.split(".")[1]
        padded_b64 = payload_b64 + "=" * (-len(payload_b64) % 4)
        raw_claims = json.loads(base64.urlsafe_b64decode(padded_b64).decode("utf-8"))
        agent_name = raw_claims.get("agent_name")
        if not agent_name and token_kid:
            agent_name = token_kid.split("-")[0]
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JWT format")

    if not agent_name:
        raise HTTPException(status_code=400, detail="Missing 'agent_name' claim in JWT")

    # 1. Мгновенная проверка в черном списке Redis (Revocation Cache)
    if is_agent_key_revoked_in_redis(agent_name, token_kid):
        log_warning(
            "Agent Request",
            f"Agent {agent_name} or key {token_kid} is blacklisted in Redis",
        )
        raise HTTPException(status_code=403, detail="Agent public key has been revoked")

    # 2. Проверка статуса агента в БД
    agent = await crud.get_agent(db, agent_name)
    if not agent:
        log_warning("Agent Request", f"Agent {agent_name} is not registered")
        raise HTTPException(status_code=404, detail="Agent not registered")

    if agent.status in ("suspended", "revoked"):
        log_warning("Agent Request", f"Agent {agent_name} has status '{agent.status}'")
        raise HTTPException(status_code=403, detail=f"Agent {agent_name} is currently {agent.status}")

    # 3. Поиск активного неотзозванного и непросроченного ключа
    active_key = await crud.get_active_agent_key(db, agent_name, token_kid)
    if not active_key:
        all_keys = await crud.list_agent_keys(db, agent_name)
        matching_key = next((k for k in all_keys if k.kid == token_kid), None) if token_kid else None
        if matching_key and matching_key.is_revoked:
            log_warning("Agent Request", f"Key {token_kid} for agent {agent_name} is revoked")
            raise HTTPException(status_code=403, detail="Agent public key has been revoked")
        if matching_key and matching_key.status == "expired":
            log_warning("Agent Request", f"Key {token_kid} for agent {agent_name} has expired")
            raise HTTPException(
                status_code=403,
                detail="Agent public key has expired (rotation required)",
            )
        log_warning("Agent Request", f"No valid active public key found for agent {agent_name}")
        raise HTTPException(status_code=403, detail="No active or valid public key found for agent")

    # 4. Проверка криптографической подписи RS256
    verified_payload = verify_agent_jwt(
        req.token,
        active_key.public_key,
        expected_kid=active_key.kid if token_kid else None,
    )
    if not verified_payload:
        log_warning("Agent Request", f"Invalid RSA signature from agent {agent_name}")
        raise HTTPException(status_code=403, detail="Invalid RSA signature")

    # 5. Защита от Replay-атак (SEC-14): проверка уникальности JTI / Nonce и контроль дрейфа времени
    jti = verified_payload.get("jti") or verified_payload.get("nonce")
    iat = verified_payload.get("iat")
    exp = verified_payload.get("exp")
    now_ts = int(time.time())

    # Проверка дрейфа времени (если указан iat)
    if iat is not None:
        try:
            iat_val = int(iat)
            if abs(now_ts - iat_val) > 300:
                log_warning(
                    "Agent Request",
                    f"Timestamp out of acceptable window for {agent_name} (drift={abs(now_ts - iat_val)}s)",
                )
                raise HTTPException(
                    status_code=400,
                    detail="Request timestamp is outside the allowed ±300s window",
                )
        except (ValueError, TypeError):
            raise HTTPException(
                status_code=400,
                detail="Некорректный формат iat",
            )

    # Атомарная фиксация идентификатора запроса для предотвращения повторного использования (Replay Attack)
    token_fp = hashlib.sha256(req.token.encode("utf-8")).hexdigest()[:32]
    replay_id = f"agent_req:{agent_name}:{jti or token_fp}"
    ttl = max(60, int(exp - now_ts)) if exp else 900
    try:
        nonce_is_new = record_admin_nonce_if_new(replay_id, ttl_seconds=ttl, redis_conn=redis_client)
    except ReplayStoreUnavailable as replay_error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Проверка nonce недоступна",
        ) from replay_error
    if not nonce_is_new:
        log_warning(
            "Agent Request",
            f"Replay attack detected: duplicate request from {agent_name} (id={jti or token_fp})",
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Replay attack detected: request token identifier '{jti or token_fp}' has already been processed",
        )

    # 6. Извлекает все поля заявки строго из верифицированного payload
    verified_agent_name = verified_payload.get("agent_name")
    if verified_agent_name != agent_name:
        log_warning(
            "Agent Request",
            f"Agent name mismatch between unverified ({agent_name}) and verified ({verified_agent_name}) claims",
        )
        raise HTTPException(status_code=403, detail="Agent name mismatch")

    document_name_ru = verified_payload.get("document_name_ru")
    document_name_en = verified_payload.get("document_name_en") or ""
    justification_ru = verified_payload.get("justification_ru")
    justification_en = verified_payload.get("justification_en") or ""

    if not document_name_ru or not justification_ru:
        raise HTTPException(
            status_code=400,
            detail="Missing required claims (document_name_ru, justification_ru) in verified JWT",
        )

    log_info(
        "Agent Request",
        f"Verified request from {verified_agent_name} (kid: {active_key.kid}) for {document_name_ru}",
    )
    return await crud.create_agent_request(
        db,
        verified_agent_name,
        document_name_ru,
        document_name_en,
        justification_ru,
        justification_en,
    )


# --- МАРШРУТЫ: ПРОКСИ LLM ---
def extract_json_from_llm(result_text: str | None) -> dict | list:
    """
    Извлекает и парсит JSON из ответа LLM, даже если он содержит
    markdown-блоки (```json ... ```), теги рассуждений (<think>...) или поясняющий текст.
    """
    if not result_text or not result_text.strip():
        raise ValueError("Пустой ответ от LLM")

    # 1. Удаляет теги <think>...</think>, если они присутствуют
    cleaned = re.sub(r"<think>.*?</think>", "", result_text, flags=re.DOTALL).strip()

    # 2. Проверяет наличие markdown fenced block: ```json ... ``` или ``` ... ```
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", cleaned, re.IGNORECASE)
    if fence_match:
        content_candidate = fence_match.group(1).strip()
        try:
            return json.loads(content_candidate)
        except json.JSONDecodeError:
            pass

    # 3. Ищем самый внешний JSON-объект {...} или массив [...]
    start_brace = cleaned.find("{")
    start_bracket = cleaned.find("[")

    if start_brace != -1 and (start_bracket == -1 or start_brace < start_bracket):
        end_brace = cleaned.rfind("}")
        if end_brace != -1 and end_brace > start_brace:
            candidate = cleaned[start_brace : end_brace + 1]
            try:
                return json.loads(candidate)
            except json.JSONDecodeError:
                pass
    elif start_bracket != -1:
        end_bracket = cleaned.rfind("]")
        if end_bracket != -1 and end_bracket > start_bracket:
            candidate = cleaned[start_bracket : end_bracket + 1]
            try:
                return json.loads(candidate)
            except json.JSONDecodeError:
                pass

    # 4. В качестве fallback пытается распарсить очищенную строку напрямую
    return json.loads(cleaned)


@app.post("/api/llm/analyze", response_model=schemas.LLMAnalyzeResponse)
async def llm_analyze(
    req: schemas.LLMAnalyzeRequest,
    current_admin: CurrentUser = Depends(require_permission(Permission.DOCUMENTS_WRITE)),
) -> schemas.LLMAnalyzeResponse:
    """Возвращает системное и краткое имя нормативного документа."""
    system_prompt = """
    Проанализируй текст нормативного документа и извлеки параметры: system_name и short_name.
    Требования к формату:

    1. system_name:
       - Уникальное системное имя документа.
       - Должно содержать исключительно латинские буквы (a-z), цифры (0-9) и знак подчеркивания (_).
       - Запрещены пробелы, слеши (/), точки (.) и символы кириллицы.
       - При наличии кириллических символов использовать строгую транслитерацию на английский.
       - Формат: [тип_документа]_[номер_документа]_[дата_без_разделителей_ddmmyyyy]
       - Примеры:
         - "Федеральный Закон №115 от 01.01.2024" -> "fz_115_01012024"
         - "Письмо Банка России №123-И от 15.08.2023" -> "pismo_br_123_i_15082023"
         - "Приказ №1 от 05.02.2025" -> "prikaz_1_05022025"

    2. short_name:
       - Краткое наименование документа без даты на конце.
       - Формируется на основе system_name с отсечением суффикса даты.
       - Примеры:
         - "fz_115_01012024" -> "fz_115"
         - "pismo_br_123_i_15082023" -> "pismo_br_123_i"
    """

    prompt = system_prompt + "\n\nТЕКСТ ДЛЯ АНАЛИЗА:\n" + req.text[:15000]

    try:
        log_info("LLM", "Starting analyze request")
        response = await default_llm_client.acompletion(
            model=RAG_DATA_MODEL_NAME,
            messages=[{"role": "user", "content": prompt}],
            **_rag_completion_options(schemas.LLMAnalyzeResponse),
        )

        result_text = response.choices[0].message.content
        parsed = extract_json_from_llm(result_text)
        if not isinstance(parsed, dict):
            raise ValueError(f"Ожидался JSON-объект, получен {type(parsed)}")
        return schemas.LLMAnalyzeResponse(**parsed)

    except Exception as e:
        log_error("LLM", f"Error in analyze: {sanitize_llm_error_text(e)}")
        raise HTTPException(status_code=500, detail="LLM Error") from None


@app.post("/api/llm/find_repealed", response_model=schemas.LLMRepealedResponse)
async def llm_find_repealed(
    req: schemas.LLMRepealedRequest,
    current_admin: CurrentUser = Depends(require_permission(Permission.DOCUMENTS_WRITE)),
) -> schemas.LLMRepealedResponse:
    """Возвращает краткие имена документов, отменяемых исходным документом."""
    system_prompt = """
    В тексте могут содержаться указания на отмену (утрату силы) старых нормативных актов.
    Твоя задача — найти все документы, которые ОТМЕНЯЮТСЯ (признаются утратившими силу) данным документом.
    Верни их в виде массива short_name (строгий транслит, только буквы, цифры, подчеркивания, без дат).

    ПРАВИЛА ИЗВЛЕЧЕНИЯ:
    1. Ищи фразы типа "Признать утратившим силу...", "Отменить..." и т.д.
    2. Извлекай тип документа и номер, превращай в транслит и соединяй через подчеркивание.
    3. Примеры:
       - Текст: "Признать утратившим силу Федеральный закон от 10.07.2002 № 86-ФЗ" -> short_name = "fz_86"
       - Текст: "Отменить Указание Банка России N 1234-У" -> short_name = "ukazanie_br_1234_u"
       - Текст: "Приказ Минфина России №10" -> short_name = "prikaz_minfina_10"
    4. Даты не включай в short_name!
    5. Если ничего не отменяется, верни пустой массив [].
    """

    text_to_analyze = "\n\n---\n\n".join(req.snippets)
    prompt = system_prompt + "\n\nФРАГМЕНТЫ ДЛЯ АНАЛИЗА:\n" + text_to_analyze

    try:
        log_info("LLM", "Starting find_repealed request")
        response = await default_llm_client.acompletion(
            model=RAG_DATA_MODEL_NAME,
            messages=[{"role": "user", "content": prompt}],
            **_rag_completion_options(schemas.LLMRepealedResponse),
        )

        result_text = response.choices[0].message.content
        parsed = extract_json_from_llm(result_text)
        if isinstance(parsed, list):
            data = {"short_names": parsed}
        elif isinstance(parsed, dict):
            if "short_names" not in parsed and len(parsed) == 1:
                val = next(iter(parsed.values()))
                if isinstance(val, list):
                    data = {"short_names": val}
                else:
                    data = parsed
            else:
                data = parsed
        else:
            raise ValueError(f"Неожиданный формат данных от LLM: {type(parsed)}")
        return schemas.LLMRepealedResponse(**data)

    except Exception as e:
        log_error("LLM", f"Error in find_repealed: {sanitize_llm_error_text(e)}")
        raise HTTPException(status_code=500, detail="LLM Error") from None


# --- МАРШРУТЫ: УПРАВЛЕНИЕ ЗАЯВКАМИ АГЕНТОВ ---


@app.post("/api/agent-requests/approve", response_model=schemas.BatchActionResponse)
async def approve_agent_requests(
    req: schemas.AgentRequestBatchAction,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.REQUESTS_MANAGE)),
):
    """Одобряет пакет заявок агентов по переданным идентификаторам."""
    await crud.update_agent_request_status(db, req.request_ids, "approved")
    await audit.log_audit_event(
        db,
        actor=current_admin,
        action="REQUESTS_APPROVED",
        status="SUCCESS",
        details={"request_ids": req.request_ids, "count": len(req.request_ids)},
    )
    return schemas.BatchActionResponse(status="ok")


@app.post("/api/agent-requests/reject", response_model=schemas.BatchActionResponse)
async def reject_agent_requests(
    req: schemas.AgentRequestBatchAction,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.REQUESTS_MANAGE)),
):
    """Отклоняет пакет заявок агентов по переданным идентификаторам."""
    await crud.update_agent_request_status(db, req.request_ids, "rejected")
    await audit.log_audit_event(
        db,
        actor=current_admin,
        action="REQUESTS_REJECTED",
        status="SUCCESS",
        details={"request_ids": req.request_ids, "count": len(req.request_ids)},
    )
    return schemas.BatchActionResponse(status="ok")


# --- МАРШРУТЫ: ЗАЩИЩЕННЫЙ ЖУРНАЛ АУДИТА (TAMPER-EVIDENT AUDIT TRAIL) ---


@app.get("/api/audit/logs", response_model=schemas.AuditLogListResponse)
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


@app.get("/api/audit/verify", response_model=schemas.AuditVerifyResponse)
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


@app.get("/api/audit/summary", response_model=schemas.AuditSummaryResponse)
async def get_audit_trail_summary(
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.AUDIT_READ)),
):
    """
    Возвращает статистику журнала аудита и актуальный статус криптографической целостности цепочки.
    """
    summary = await audit.get_audit_summary(db)
    return schemas.AuditSummaryResponse(**summary)
