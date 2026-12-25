"""Точка входа самостоятельного системного сервиса RAG API (поиск, источники, отчёты, заявки)."""

import asyncio
import hmac
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

try:
    import redis  # type: ignore
except ImportError:
    redis = None

from src.admin.servers.rag.api.routers.runtime import router as rag_runtime_router
from src.admin.servers.rag.api.routers.search import router as rag_search_router
from src.admin.servers.shared.db.database import engine, validate_database_env
from src.admin.servers.shared.security._state import _strict_security_enabled
from src.admin.servers.shared.security.mtls import resolve_proxy_secret, run_revocation_listener
from src.common.logging import log_error, log_info, log_warning
from src.common.security.production_secrets import reject_known_placeholder_secrets
from src.common.storage.redis_factory import redis_connection_kwargs

REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD", "")
REDIS_SSL = os.getenv("REDIS_SSL", "true" if _strict_security_enabled() else "false").lower() in ("true", "1", "yes")
REDIS_SSL_CA = os.getenv("REDIS_SSL_CA_CERTS", "/certs/ca.crt")


def _open_redis_blacklist():
    """Открывает клиент Redis для проверки отзыва сертификатов и защиты от повтора nonce."""
    if redis is None:
        return None
    try:
        kwargs = redis_connection_kwargs(
            REDIS_HOST,
            REDIS_PORT,
            REDIS_PASSWORD,
            use_ssl=REDIS_SSL,
            ca_file=REDIS_SSL_CA,
        )
        client = redis.Redis(username="rag_api_app", **kwargs)
        if not client.ping():
            client.close()
            return None
        return client
    except Exception as exc:
        log_error("RAG API", f"Не удалось инициализировать клиент Redis: {exc}")
        return None


redis_blacklist = _open_redis_blacklist()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Проверяет настройки и в строгом режиме требует доступный Redis до начала приёма запросов."""
    validate_database_env()
    if _strict_security_enabled():
        reject_known_placeholder_secrets(
            extra={
                "PROXY_RAG_SECRET": resolve_proxy_secret("PROXY_RAG_SECRET"),
                "DATA_ENCRYPTION_KEY": os.getenv("DATA_ENCRYPTION_KEY", ""),
                "CHROMA_AUTH_TOKEN": os.getenv("CHROMA_AUTH_TOKEN", ""),
                "POSTGRES_PASSWORD": os.getenv("POSTGRES_PASSWORD", ""),
                "REDIS_PASSWORD": REDIS_PASSWORD,
            }
        )
        if not resolve_proxy_secret("PROXY_RAG_SECRET"):
            raise RuntimeError("STRICT_SECURITY: PROXY_RAG_SECRET must be set")
        if redis_blacklist is None:
            raise RuntimeError("STRICT_SECURITY: Redis is required for RAG certificate revocation and replay protection")

    listener_task = None
    if redis_blacklist is not None:
        try:
            listener_task = asyncio.create_task(run_revocation_listener(redis_blacklist))
            log_info("RAG API", "Фоновый слушатель отзывов Redis запущен")
        except Exception as exc:
            log_warning("RAG API", f"Не удалось запустить фоновый слушатель отзывов: {exc}")

    yield

    if listener_task is not None:
        listener_task.cancel()
        try:
            await listener_task
        except asyncio.CancelledError:
            pass

    try:
        await engine.dispose()
    except Exception as exc:
        log_warning("RAG API", f"Сбой при вызове engine.dispose: {exc}")

    try:
        if redis_blacklist is not None:
            if hasattr(redis_blacklist, "aclose"):
                await redis_blacklist.aclose()
            elif hasattr(redis_blacklist, "close"):
                res = redis_blacklist.close()
                if asyncio.iscoroutine(res):
                    await res
    except Exception as exc:
        log_warning("RAG API", f"Сбой при закрытии redis_blacklist: {exc}")


_OPENAPI_KWARGS: dict[str, None] = (
    {"docs_url": None, "redoc_url": None, "openapi_url": None}
    if _strict_security_enabled()
    else {}
)
app = FastAPI(title="Financial MAS - RAG API", version="1.0.0", lifespan=lifespan, **_OPENAPI_KWARGS)


@app.middleware("http")
async def rag_proxy_secret_middleware(request: Request, call_next):
    """Проверяет секрет внутреннего прокси на всех маршрутах, кроме /health."""
    if request.url.path == "/health":
        return await call_next(request)
    expected_secret = resolve_proxy_secret("PROXY_RAG_SECRET")
    presented_secret = request.headers.get("x-proxy-secret", "").strip()
    if not expected_secret or not hmac.compare_digest(presented_secret, expected_secret):
        return JSONResponse(status_code=403, content={"detail": "Недопустимый заголовок внутреннего прокси"})
    return await call_next(request)


app.state.redis = redis_blacklist
app.include_router(rag_search_router)
app.include_router(rag_runtime_router)


@app.get("/health")
async def health_check() -> dict[str, str]:
    """Возвращает статус готовности процесса системного RAG API."""
    return {"status": "ok"}
