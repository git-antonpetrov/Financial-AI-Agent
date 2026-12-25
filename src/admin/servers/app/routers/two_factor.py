"""Предоставляет маршруты настройки и проверки двухфакторной аутентификации 2FA (TOTP)."""

import os
import secrets
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.admin.servers.app.db import crud, schemas
from src.admin.servers.shared.db import audit
from src.admin.servers.app.db.database import get_db
from src.admin.servers.app.security import config
from src.admin.servers.app.security import (
    VALID_ADMIN_USERS,
    CurrentUser,
    Permission,
    check_rate_limit,
    clear_login_failures,
    generate_qr_svg,
    generate_totp_secret,
    get_client_ip,
    get_pending_totp_secret,
    get_totp_uri,
    is_login_failure_blocked,
    record_login_failure,
    require_permission,
    set_pending_totp_secret,
    settings,
    totp_setting_key,
    verify_password,
    verify_totp_code,
)
from src.common.logging import log_error, log_warning

def _no_cache(response: Response) -> None:
    """Запрещает кэширование ответов маршрутов двухфакторной аутентификации."""
    response.headers["Cache-Control"] = "no-store"


router = APIRouter(tags=["TwoFactor"], dependencies=[Depends(_no_cache)])


def _get_redis_client() -> Any | None:
    """Возвращает клиент Redis административного API."""
    return config.redis_client


async def check_totp_enrolled(db: AsyncSession, username: str = "admin") -> bool:
    """Проверяет, завершена ли первичная привязка 2FA хотя бы одним успешным входом.

    Аргументы:
        db: Асинхронная сессия базы данных.
        username: Имя учётной записи администратора.

    Возвращает:
        True, если первичная привязка 2FA завершена, иначе False.

    Вызывает:
        HTTPException: Ошибка 503 при сбое чтения статуса 2FA из базы данных.
    """
    normalized_user = (username or "admin").strip().lower()
    if _get_redis_client():
        try:
            val = _get_redis_client().get(f"auth:totp_enrolled:{normalized_user}")
            if val is not None:
                return str(val) == "1"
        except Exception:
            pass
    setting_key = totp_setting_key(normalized_user)
    try:
        db_secret = await crud.get_system_setting(db, setting_key)
    except Exception as exc:
        log_error("Auth", f"Ошибка чтения настройки 2FA из БД для {normalized_user}: {type(exc).__name__}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Не удалось проверить статус 2FA",
        ) from exc
    if db_secret:
        if _get_redis_client():
            try:
                _get_redis_client().set(f"auth:totp_enrolled:{normalized_user}", "1")
            except Exception:
                pass
        return True
    if normalized_user != "admin":
        if os.getenv(setting_key, "").strip():
            return True
        return False
    try:
        from sqlalchemy import select
        from src.admin.servers.shared.db.models import AuditLog

        res = await db.execute(
            select(AuditLog.id)
            .where(
                AuditLog.actor == "admin",
                AuditLog.action.in_(["AUTH_LOGIN_SUCCESS", "AUTH_2FA_ONBOARDED_PERSISTED"]),
            )
            .limit(1)
        )
        has_login = res.scalar_one_or_none() is not None
    except Exception as exc:
        log_error("Auth", f"Ошибка чтения журнала аудита 2FA из БД: {type(exc).__name__}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Не удалось проверить статус 2FA",
        ) from exc
    if has_login and _get_redis_client():
        try:
            _get_redis_client().set("auth:totp_enrolled:admin", "1")
        except Exception:
            pass
    return has_login


@router.get("/api/auth/2fa/status")
async def get_2fa_status(db: AsyncSession = Depends(get_db), username: str = "admin"):
    """Возвращает статус активности обязательной двухфакторной аутентификации 2FA."""
    target_user = username if isinstance(username, str) and username.strip() else "admin"
    enrolled = await check_totp_enrolled(db, username=target_user)
    return {
        "enabled": settings.is_2fa_enabled(),
        "enrolled": enrolled,
        "method": "TOTP_RFC_6238" if settings.is_2fa_enabled() else "none",
    }


@router.post("/api/auth/2fa/pair", response_model=schemas.TwoFactorPairResponse)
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
    if is_login_failure_blocked(failed_key):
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
        record_login_failure(failed_key)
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
        record_login_failure(failed_key)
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

    # Проверка recovery / bootstrap токена администратора
    expected_setup_token = os.getenv("ADMIN_SETUP_TOKEN", "").strip()
    supplied_setup_token = (payload.setup_token or "").strip()
    has_valid_setup_token = bool(
        supplied_setup_token
        and expected_setup_token
        and secrets.compare_digest(supplied_setup_token, expected_setup_token)
    )

    if is_enrolled and not has_valid_setup_token:
        if supplied_setup_token:
            record_login_failure(failed_key)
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
    clear_login_failures(failed_key)

    # 1. При первичной привязке супер-администратора с преднастроенным ADMIN_TOTP_SECRET
    #    отдаёт постоянный секрет.
    # 2. При восстановлении доступа (is_enrolled и валидный setup_token), для оператора/аудитора
    #    или при чистом онбординге генерирует новый 160-битный секрет и сохраняет его в pending.
    if settings.ADMIN_TOTP_SECRET and normalized_user == "admin" and not (is_enrolled and has_valid_setup_token):
        secret = settings.ADMIN_TOTP_SECRET
    else:
        secret = generate_totp_secret()
        set_pending_totp_secret(normalized_user, secret, ttl_seconds=300, redis_conn=_get_redis_client())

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


@router.get("/api/auth/2fa/setup")
async def get_2fa_setup(
    current_admin: CurrentUser = Depends(require_permission(Permission.SECURITY_MANAGE)),
    db: AsyncSession = Depends(get_db),
):
    """Возвращает данные подключения 2FA (секрет, URI, SVG QR-код) для текущего или нового ключа."""
    normalized_user = current_admin.username.lower()
    setting_key = totp_setting_key(normalized_user)
    try:
        stored_secret = await crud.get_system_setting(db, setting_key)
    except Exception as exc:
        log_error("Auth", f"Ошибка чтения секрета 2FA из БД для {normalized_user}: {type(exc).__name__}")
        stored_secret = None
    env_secret = (
        settings.ADMIN_TOTP_SECRET if normalized_user == "admin" else os.getenv(setting_key, "").strip()
    )
    configured_secret = stored_secret or env_secret
    if configured_secret:
        secret = configured_secret
        is_configured = True
    else:
        redis_conn = _get_redis_client()
        pending_secret = get_pending_totp_secret(normalized_user, redis_conn=redis_conn)
        if pending_secret:
            secret = pending_secret
        else:
            secret = generate_totp_secret()
            set_pending_totp_secret(
                normalized_user,
                secret,
                ttl_seconds=300,
                redis_conn=redis_conn,
            )
        is_configured = False
    uri = get_totp_uri(secret, username=current_admin.username)
    qr_svg = generate_qr_svg(uri)
    return {
        "secret": secret,
        "provisioning_uri": uri,
        "issuer": "Financial-AI-Agent",
        "qr_svg": qr_svg,
        "is_configured": is_configured,
    }


@router.post("/api/auth/2fa/setup")
async def setup_2fa(
    current_admin: CurrentUser = Depends(require_permission(Permission.SECURITY_MANAGE)),
):
    """Генерирует новый секрет TOTP, сохраняет его в pending и возвращает URI и SVG QR-код."""
    new_secret = generate_totp_secret()
    set_pending_totp_secret(
        current_admin.username.lower(),
        new_secret,
        ttl_seconds=300,
        redis_conn=_get_redis_client(),
    )
    uri = get_totp_uri(new_secret, username=current_admin.username)
    qr_svg = generate_qr_svg(uri)
    return {
        "secret": new_secret,
        "provisioning_uri": uri,
        "issuer": "Financial-AI-Agent",
        "qr_svg": qr_svg,
        "is_configured": False,
    }


@router.post("/api/auth/2fa/verify-test")
async def verify_2fa_test(
    code: str = Form(...),
    secret: str | None = Form(default=None),
    current_admin: CurrentUser = Depends(require_permission(Permission.SECURITY_MANAGE)),
    db: AsyncSession = Depends(get_db),
):
    """Проверяет одноразовый 6-значный код при привязке аутентификатора."""
    check_secret = (secret or "").strip()
    if not check_secret:
        normalized_user = current_admin.username.lower()
        setting_key = totp_setting_key(normalized_user)
        try:
            stored_secret = await crud.get_system_setting(db, setting_key)
        except Exception as exc:
            log_error("Auth", f"Ошибка чтения секрета 2FA из БД для {normalized_user}: {type(exc).__name__}")
            stored_secret = None
        env_secret = (
            settings.ADMIN_TOTP_SECRET if normalized_user == "admin" else os.getenv(setting_key, "").strip()
        )
        check_secret = stored_secret or env_secret
    if not check_secret:
        raise HTTPException(status_code=400, detail="No TOTP secret configured to verify")
    if not verify_totp_code(check_secret, code):
        raise HTTPException(status_code=400, detail="Invalid verification code")
    return {"status": "ok", "message": "2FA TOTP code verified successfully"}
