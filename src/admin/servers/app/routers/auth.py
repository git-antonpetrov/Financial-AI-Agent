"""Предоставляет маршруты аутентификации, управления сессиями и отзыва сертификатов."""

import os
import secrets
from datetime import UTC, datetime
from typing import Any

import jwt
from fastapi import APIRouter, Body, Depends, Form, Header, HTTPException, Request, Response, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.ext.asyncio import AsyncSession

from src.admin.document_processing.contracts.upload import ORIGIN_CAPABILITY_HEADER, ORIGIN_CAPABILITY_VERSION

from src.admin.servers.app.db import crud, schemas
from src.admin.servers.shared.db import audit
from src.admin.servers.app.db.database import get_db
from src.admin.servers.app.security import config
from src.admin.servers.app.security import (
    ROLE_DESCRIPTIONS,
    ROLE_PERMISSIONS,
    VALID_ADMIN_USERS,
    CurrentUser,
    Permission,
    ReplayStoreUnavailable,
    Role,
    calculate_key_fingerprint,
    check_and_record_totp_replay,
    check_rate_limit,
    clear_login_failures,
    clear_pending_totp_secret,
    create_access_token,
    create_refresh_token,
    decode_access_token,
    get_client_ip,
    get_current_admin,
    get_current_user,
    get_pending_totp_secret,
    is_login_failure_blocked,
    oauth2_scheme,
    record_login_failure,
    require_permission,
    revoke_certificate_in_redis,
    settings,
    totp_setting_key,
    verify_mtls_client_certificate,
    verify_password,
    verify_totp_code,
)
from src.admin.servers.app.security.auth import rotate_refresh_token, token_blacklist_key
from src.common.logging import log_error, log_info, log_success, log_warning


def _no_cache(response: Response) -> None:
    """Запрещает кэширование ответов маршрутов аутентификации."""
    response.headers["Cache-Control"] = "no-store"


router = APIRouter(tags=["Auth"], dependencies=[Depends(_no_cache)])

USER_ROLE_MAPPING: dict[str, Role] = {
    "admin": Role.SUPERADMIN,
    "operator": Role.OPERATOR,
    "auditor": Role.AUDITOR,
}


def _get_redis_client() -> Any | None:
    """Возвращает клиент Redis административного API."""
    return config.redis_client


@router.get("/api/auth/public-key")
async def get_server_public_key(response: Response):
    """Возвращает публичный ключ и сертификат сервера для проверки подписей квитанций."""
    response.headers[ORIGIN_CAPABILITY_HEADER] = ORIGIN_CAPABILITY_VERSION
    return {
        "algorithm": settings.ALGORITHM,
        "public_key": settings.PUBLIC_KEY,
        "certificate": settings.SERVER_CERT or None,
        "fingerprint": calculate_key_fingerprint(settings.PUBLIC_KEY),
    }


# --- МАРШРУТЫ: АВТОРИЗАЦИЯ ---
@router.post("/login", response_model=schemas.TokenResponse)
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
    if is_login_failure_blocked(failed_key):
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
        record_login_failure(failed_key)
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
        record_login_failure(failed_key)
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
    pending_secret = get_pending_totp_secret(normalized_user, redis_conn=_get_redis_client())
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

        setting_key = totp_setting_key(normalized_user)
        try:
            stored_secret = await crud.get_system_setting(db, setting_key)
        except Exception:
            stored_secret = None
        if normalized_user == "admin":
            existing_secret = settings.ADMIN_TOTP_SECRET or stored_secret
        else:
            env_secret = os.getenv(setting_key, "").strip()
            existing_secret = stored_secret or env_secret

        # При активной привязке/восстановлении новый pending_secret имеет приоритет над старым секретом.
        used_pending_secret = False
        if pending_secret and verify_totp_code(pending_secret, totp_code):
            used_pending_secret = True
        elif not (existing_secret and verify_totp_code(existing_secret, totp_code)):
            record_login_failure(failed_key)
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
                    key=setting_key,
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
            clear_pending_totp_secret(normalized_user, redis_conn=_get_redis_client())
            await audit.log_audit_event(
                db,
                actor=matched_user,
                action="AUTH_2FA_ONBOARDED_PERSISTED",
                status="SUCCESS",
                actor_ip=client_ip,
                details="2FA successfully onboarded and persisted to encrypted storage",
            )

        # Отмечает завершение привязки 2FA в Redis по нормализованному имени пользователя
        if _get_redis_client():
            try:
                _get_redis_client().set(f"auth:totp_enrolled:{normalized_user}", "1")
            except Exception:
                pass

    # Сбрасывает счетчик неудачных попыток при успешной авторизации
    clear_login_failures(failed_key)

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
        "role": user_role.value,
    }


@router.get("/api/auth/me", response_model=schemas.CurrentUserResponse)
async def get_current_user_profile(
    current_user: CurrentUser = Depends(get_current_user),
):
    """Возвращает профиль текущего авторизованного пользователя, его роль и список разрешений."""
    return schemas.CurrentUserResponse(
        username=current_user.username,
        role=current_user.role.value,
        permissions=sorted([p.value for p in current_user.permissions]),
    )


@router.get("/api/auth/roles", response_model=schemas.RoleMatrixResponse)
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


@router.get("/api/auth/mtls/status")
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


@router.post("/api/auth/refresh", response_model=schemas.TokenResponse)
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
    new_access, new_refresh, username, role = rotate_refresh_token(req.refresh_token)
    await audit.log_audit_event(
        db,
        actor=username,
        action="AUTH_TOKEN_REFRESH",
        status="SUCCESS",
        actor_ip=get_client_ip(request),
    )
    return {
        "access_token": new_access,
        "token_type": "bearer",
        "refresh_token": new_refresh,
        "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "role": role,
    }


@router.post("/api/auth/logout")
async def logout(
    request: Request,
    req: schemas.LogoutRequest | None = Body(default=None),
    token: str = Depends(oauth2_scheme),
    current_admin: CurrentUser = Depends(get_current_admin),
    db: AsyncSession = Depends(get_db),
):
    """Отзывает токены и записывает их ключи в чёрный список Redis без сырых JWT."""
    redis_blacklist = config.redis_blacklist

    if redis_blacklist is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Не удалось отозвать токен: хранилище отзыва недоступно",
        )

    actor_username = current_admin.username if isinstance(current_admin, CurrentUser) else str(current_admin)
    now_ts = int(datetime.now(UTC).timestamp())
    try:
        payload = decode_access_token(token)
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    jti = payload.get("jti")
    exp = payload.get("exp")
    ttl = max(1, exp - now_ts) if exp else settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    access_key = token_blacklist_key(token, jti)

    refresh_key: str | None = None
    refresh_ttl: int | None = None
    if req and req.refresh_token:
        try:
            ref_payload = decode_access_token(req.refresh_token)
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid refresh token",
            ) from exc
        if ref_payload.get("type") != "refresh" or ref_payload.get("sub") != actor_username:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid refresh token for current user",
            )
        ref_jti = ref_payload.get("jti")
        ref_exp = ref_payload.get("exp")
        refresh_ttl = max(1, ref_exp - now_ts) if ref_exp else settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
        refresh_key = token_blacklist_key(req.refresh_token, ref_jti)

    try:
        redis_blacklist.setex(access_key, ttl, "revoked")
        if refresh_key is not None and refresh_ttl is not None:
            redis_blacklist.setex(refresh_key, refresh_ttl, "revoked")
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


@router.post("/api/certificates/revoke")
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
        redis_conn=_get_redis_client(),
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
