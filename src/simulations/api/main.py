import sys
from pathlib import Path

# Добавляет корень проекта в sys.path.
sys.path.append(str(Path(__file__).resolve().parents[3]))

import asyncio
import hmac
import os
from contextlib import asynccontextmanager

# pyrefly: ignore [missing-import]
from fastapi import FastAPI, Request, status

# pyrefly: ignore [missing-import]
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from src.common.crl import client_serial_is_revoked, parse_serial_number
from src.common.domain_validation import (
    DEFAULT_ADMIN_DOMAIN as DEFAULT_ADMIN_DOMAIN,
    DEFAULT_ADMIN_LOCAL_DOMAIN as DEFAULT_ADMIN_LOCAL_DOMAIN,
    build_service_cors_origins,
)
from src.common.production_secrets import reject_known_placeholder_secrets
from src.simulations.api.core.auth import is_simulation_entity_revoked, run_simulation_revocation_listener
from src.simulations.core.crypto.enclave_verifier import get_enclave_verifier
from src.simulations.api.routers.bank import (
    pki_router as bank_pki_router,
)

# Здесь будут импорты роутеров
from src.simulations.api.routers.bank import (
    router as bank_router,
)
from src.simulations.api.routers.invest import router as invest_router
from src.simulations.api.routers.ruble import router as ruble_router
from src.simulations.core.utils.console_logger import log_error, log_info, log_warning
from src.simulations.db.bank.db.client import ensure_schema as ensure_bank_schema
from src.simulations.db.bank.db.client import get_async_engine as get_bank_engine
from src.simulations.db.digital_ruble.db.client import ensure_schema as ensure_ruble_schema
from src.simulations.db.digital_ruble.db.client import (
    get_async_engine as get_ruble_engine,
)
from src.simulations.db.invest.db.client import ensure_schema as ensure_invest_schema
from src.simulations.db.invest.db.client import get_async_engine as get_invest_engine


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
SIMULATION_WEBVIEW_ORIGINS: tuple[str, ...] = (
    "http://localhost:8001",
    "http://localhost:8002",
    "http://localhost:5173",
    "tauri://localhost",
    "https://tauri.localhost",
    "http://tauri.localhost",
    "asset://localhost",
)


def build_cors_allowed_origins() -> list[str]:
    """Формирует список разрешённых CORS origin шлюза симуляций.

    Сохраняет локальные WebView-ориджины, добавляет ``https://``-ориджины из
    ``ADMIN_DOMAIN`` и ``ADMIN_LOCAL_DOMAIN`` (с дефолтами при пустых значениях)
    и при наличии дополняет список валидированными origin из ``CORS_ALLOWED_ORIGINS``.

    Возвращает:
        Уникальный список разрешённых origin с сохранением порядка.

    Вызывает:
        ValueError: Обнаружен невалидный домен или небезопасный origin.
    """
    return build_service_cors_origins(webview_origins=SIMULATION_WEBVIEW_ORIGINS)


def validate_simulation_security() -> None:
    """Проверяет строгий контур шлюза симуляции перед приёмом запросов.

    При STRICT_SECURITY требует подпись анклава, подпись оракула, непустой
    PROXY_INTERNAL_SECRET и запрещает известные плейсхолдеры секретов.

    Вызывает:
        RuntimeError: Строгий режим включён, а флаг или секрет не соответствует политике.
    """
    strict_sec = os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes")
    if not strict_sec:
        return
    require_enclave = os.getenv("REQUIRE_ENCLAVE_SIGNATURE", "true").lower() in (
        "true",
        "1",
        "yes",
    )
    if not require_enclave:
        raise RuntimeError("STRICT_SECURITY: REQUIRE_ENCLAVE_SIGNATURE must be true in production")
    require_oracle = os.getenv("REQUIRE_ORACLE_SIGNATURE", "true").lower() in (
        "true",
        "1",
        "yes",
    )
    if not require_oracle:
        raise RuntimeError("STRICT_SECURITY: REQUIRE_ORACLE_SIGNATURE must be true in production")
    proxy_secret = os.getenv("PROXY_INTERNAL_SECRET", "").strip()
    if not proxy_secret:
        raise RuntimeError("STRICT_SECURITY: PROXY_INTERNAL_SECRET must be set")
    reject_known_placeholder_secrets()


def request_has_valid_proxy_secret(
    path: str,
    client_host: str | None,
    presented_secret: str | None,
) -> bool:
    """Сообщает, пропускает ли шлюз запрос с данным секретом прокси.

    Адрес loopback на /health проходит без секрета, потому что контейнер так
    проверяет собственную работоспособность. Остальные запросы требуют точное
    совпадение заголовка X-Proxy-Secret с PROXY_INTERNAL_SECRET.

    Аргументы:
        path: Путь запроса.
        client_host: Адрес TCP-клиента. Пустое значение не считается loopback.
        presented_secret: Значение заголовка X-Proxy-Secret.

    Возвращает:
        True, если запрос можно передать в обработчик.
    """
    if path == "/health" and (client_host or "") in _LOOPBACK_HOSTS:
        return True
    expected = os.getenv("PROXY_INTERNAL_SECRET", "").strip()
    presented = (presented_secret or "").strip()
    if not expected or not presented:
        return False
    return hmac.compare_digest(presented, expected)


async def init_simulation_schemas() -> None:
    """Создаёт отсутствующие таблицы и колонки всех баз симуляции без заполнения учебными данными."""
    await ensure_bank_schema()
    await ensure_invest_schema()
    await ensure_ruble_schema()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Запускает проверку строгого контура, миграцию схем БД и слушатель отзывов Redis.

    Побочные эффекты:
        Инициализирует и обновляет схемы ``bank``, ``invest`` и ``digital_ruble``,
        поднимает фоновую задачу Pub/Sub и закрывает пулы PostgreSQL при остановке.
    """
    validate_simulation_security()
    await init_simulation_schemas()

    # Фоновая задача мгновенной синхронизации отзывов через Redis Pub/Sub (SEC-09)
    listener_task = None
    should_run_listener = os.getenv("ENABLE_REVOCATION_LISTENER", "true").lower() in ("true", "1")
    if should_run_listener:
        try:
            listener_task = asyncio.create_task(run_simulation_revocation_listener())
            log_info("Simulation API", "Фоновый слушатель отзывов Redis запущен")
        except Exception as e:
            log_warning("Simulation API", f"Не удалось запустить фоновый слушатель отзывов: {e}")

    log_info("Simulation API", "Simulation API запущен и готов к работе")
    yield

    if listener_task:
        listener_task.cancel()
        try:
            await listener_task
        except asyncio.CancelledError:
            pass

    # Корректное освобождение пулов соединений PostgreSQL (SEC-18)
    for engine_fn, name in [
        (get_bank_engine, "Bank DB"),
        (get_invest_engine, "Invest DB"),
        (get_ruble_engine, "Digital Ruble DB"),
    ]:
        try:
            engine = engine_fn()
            await engine.dispose()
            log_info(
                "Simulation API",
                f"Пул соединений {name} успешно освобожден (engine.dispose)",
            )
        except Exception as e:
            log_error("Simulation API", f"Ошибка при освобождении пула {name}: {e}")


app = FastAPI(
    title="Financial AI Agent - Simulation API",
    description="""
    Единый API-шлюз симуляции для взаимодействия MCP-серверов (агента)
    с Банком, Инвестициями и Цифровым рублем.
    Обеспечивает кросс-доменные операции и централизованный доступ к изолированным БД.
    """,
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=build_cors_allowed_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-Bootstrap-Token",
        "x-bootstrap-token",
        "X-Enclave-Signature",
        "x-enclave-signature",
        "X-Agent-Cert",
        "x-agent-cert",
        "X-Enclave-Cert",
        "x-enclave-cert",
        "X-Signature",
        "x-signature",
        "X-Cert",
        "x-cert",
        "X-Nonce",
        "x-nonce",
        "X-Timestamp",
        "x-timestamp",
        "X-Bank-Signature",
        "x-bank-signature",
    ],
    expose_headers=[
        "X-Bank-Signature",
        "X-Bank-Cert-Fingerprint",
        "X-Bank-Cert-Serial",
        "X-Nonce",
        "X-Timestamp",
    ],
)


@app.middleware("http")
async def proxy_secret_middleware(request: Request, call_next):
    """Отклоняет прямой вызов шлюза без верного секрета обратного прокси.

    Секрет закрывает обращение мимо Caddy. Проверка /health с loopback остаётся
    без секрета, чтобы healthcheck контейнера не требовал заголовок. Если прокси
    передал серийный номер, шлюз сверяет его с подписанным списком отзыва.
    """
    host = request.client.host if request.client else None
    presented = request.headers.get("x-proxy-secret")
    if not request_has_valid_proxy_secret(request.url.path, host, presented):
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": "Неверный или отсутствующий X-Proxy-Secret"},
        )
    revoked = rejected_revoked_client(request)
    if revoked is not None:
        return revoked
    return await call_next(request)


def _fingerprint_candidates(raw_fp: str) -> tuple[str, ...]:
    """Формирует нормализованные варианты SHA-256 отпечатка клиентского сертификата."""
    cleaned = raw_fp.strip().lower()
    if not cleaned:
        return ()
    raw_hex = cleaned[7:].strip() if cleaned.startswith("sha256:") else cleaned
    compact_hex = raw_hex.replace(":", "")
    candidates = {cleaned, raw_hex, compact_hex}
    if compact_hex:
        candidates.add(f"sha256:{compact_hex}")
    return tuple(c for c in candidates if c)


def rejected_revoked_client(request: Request) -> JSONResponse | None:
    """Возвращает отказ, если серийный номер или отпечаток клиентского сертификата отозван.

    Аргументы:
        request: Входящий запрос шлюза.

    Возвращает:
        Ответ 401 или 503. ``None``, если заголовки сертификата отсутствуют
        или сертификат не числится отозванным.
    """
    serial = request.headers.get("x-client-cert-serial")
    fp_header = request.headers.get("x-client-cert-fingerprint")
    if not serial and not fp_header:
        return None
    strict = os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes")
    if serial:
        try:
            if client_serial_is_revoked(serial):
                return JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"detail": "Клиентский сертификат отозван"},
                )
        except FileNotFoundError:
            if strict:
                return JSONResponse(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    content={"detail": "Список отзыва сертификатов недоступен"},
                )
        except ValueError:
            if strict:
                return JSONResponse(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    content={"detail": "Список отзыва сертификатов недействителен"},
                )

    serial_candidates = tuple(str(num) for num in parse_serial_number(serial)) if serial else ()
    fp_candidates = _fingerprint_candidates(fp_header) if fp_header else ()
    for key in (*serial_candidates, *fp_candidates):
        if is_simulation_entity_revoked(key):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Клиентский сертификат отозван"},
            )

    try:
        redis_cli = getattr(get_enclave_verifier().nonce_store, "redis_client", None)
    except Exception:
        redis_cli = None
    if redis_cli is not None:
        try:
            if any(redis_cli.exists(f"revoked:cert:serial:{s}") for s in serial_candidates) or any(
                redis_cli.exists(f"revoked:cert:fp:{fp}") for fp in fp_candidates
            ):
                return JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"detail": "Клиентский сертификат отозван"},
                )
        except Exception:
            if strict:
                return JSONResponse(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    content={"detail": "Список отзыва сертификатов недоступен"},
                )
    return None


# Подключение роутеров
app.include_router(bank_pki_router, prefix="/bank", tags=["Bank PKI"])
app.include_router(bank_router, prefix="/bank", tags=["Bank"])
app.include_router(invest_router, prefix="/invest", tags=["Invest"])
app.include_router(ruble_router, prefix="/ruble", tags=["Digital Ruble"])


@app.get("/health")
async def health_check():
    """
    Эндпоинт для проверки жизнеспособности (health check) API.
    """
    return {"status": "ok", "message": "Simulation API is running"}


if __name__ == "__main__":
    from src.simulations.api.serve import main

    main()
