"""Реализует аутентификацию JWT RS256, ротацию refresh-токенов и проверки RBAC."""

import os
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status

from src.admin.servers.app.security.rbac import (
    ROLE_PERMISSIONS,
    CurrentUser,
    Permission,
    Role,
)
from src.admin.servers.app.security.config import VALID_ADMIN_USERS, oauth2_scheme
from src.admin.servers.shared.security._state import get_redis_blacklist, get_settings
from src.common.logging import log_error, log_warning


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Проверяет соответствие открытого пароля его bcrypt-хэшу."""
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def get_password_hash(password: str) -> str:
    """Формирует bcrypt-хэш из переданного пароля."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def resolve_declared_role(role: str | Role | None, payload_role: object) -> str:
    """Возвращает роль из перечисления Role.

    Пустая или неизвестная роль поднимает ValueError и не заменяется на SUPERADMIN.
    Явный аргумент важнее поля role в данных токена. None в аргументе читает это поле.

    Аргументы:
        role: Роль, переданная конструктором токена.
        payload_role: Значение поля role в полезной нагрузке. Используется только
            когда аргумент role равен None.

    Возвращает:
        Строковое значение роли из перечисления.

    Вызывает:
        ValueError: Роль пустая, состоит из пробелов или отсутствует в перечислении.
    """
    candidate = payload_role if role is None else role
    if isinstance(candidate, Role):
        return candidate.value
    if candidate is None or not str(candidate).strip():
        raise ValueError("Роль токена не задана")
    role_text = str(candidate).strip().lower()
    try:
        return Role(role_text).value
    except ValueError as exc:
        raise ValueError(f"Неизвестная роль токена: {role_text}") from exc


def create_access_token(data: dict, role: str | Role | None = None) -> str:
    """Создаёт короткоживущий access-токен RS256 с указанной ролью RBAC.

    Срок действия берётся из ACCESS_TOKEN_EXPIRE_MINUTES. Конструктор не
    подставляет SUPERADMIN, если роль пустая или не входит в перечисление.

    Аргументы:
        data: Поля полезной нагрузки. Поле sub задаёт учётную запись.
        role: Роль RBAC. None читает поле role из data.

    Возвращает:
        Подписанный JWT типа access.

    Вызывает:
        ValueError: Роль пустая или неизвестная.
    """
    to_encode = data.copy()
    now = datetime.now(UTC)
    expire = now + timedelta(minutes=get_settings().ACCESS_TOKEN_EXPIRE_MINUTES)

    role_str = resolve_declared_role(role, to_encode.get("role"))
    role_enum = Role(role_str)

    perms = [p.value for p in ROLE_PERMISSIONS.get(role_enum, set())]
    sub = to_encode.get("sub", "admin")

    to_encode.update(
        {
            "sub": sub,
            "role": role_str,
            "permissions": perms,
            "type": "access",
            "iat": now,
            "exp": expire,
            "jti": str(uuid.uuid4()),
        }
    )
    encoded_jwt = jwt.encode(to_encode, get_settings().PRIVATE_KEY, algorithm=get_settings().ALGORITHM)
    return encoded_jwt


def create_refresh_token(data: dict, role: str | Role | None = None) -> str:
    """Создаёт refresh-токен RS256 и сохраняет переданную роль.

    Срок действия берётся из REFRESH_TOKEN_EXPIRE_DAYS. Конструктор не
    подставляет SUPERADMIN, если роль пустая или не входит в перечисление.

    Аргументы:
        data: Поля полезной нагрузки. Поле sub задаёт учётную запись.
        role: Роль RBAC. None читает поле role из data.

    Возвращает:
        Подписанный JWT типа refresh.

    Вызывает:
        ValueError: Роль пустая или неизвестная.
    """
    to_encode = data.copy()
    now = datetime.now(UTC)
    expire = now + timedelta(days=get_settings().REFRESH_TOKEN_EXPIRE_DAYS)

    role_str = resolve_declared_role(role, to_encode.get("role"))
    sub = to_encode.get("sub", "admin")
    to_encode.update(
        {
            "sub": sub,
            "role": role_str,
            "type": "refresh",
            "iat": now,
            "exp": expire,
            "jti": str(uuid.uuid4()),
        }
    )
    encoded_jwt = jwt.encode(to_encode, get_settings().PRIVATE_KEY, algorithm=get_settings().ALGORITHM)
    return encoded_jwt


def decode_access_token(token: str) -> dict:
    """Декодирует и валидирует токен публичным RSA-ключом (RS256), защищая от подделки и подмены алгоритма."""
    return jwt.decode(
        token,
        get_settings().PUBLIC_KEY,
        algorithms=[get_settings().ALGORITHM],
        options={"require": ["exp"]},
    )


async def get_current_admin(token: str = Depends(oauth2_scheme)) -> CurrentUser:
    """
    Проверяет JWT access-токен администратора по RS256, валидирует его статус в черном списке Redis
    и возвращает CurrentUser с ролью и гранулярными разрешениями.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_access_token(token)
        username: str = payload.get("sub")
        token_type: str = payload.get("type", "access")
        if not username or token_type != "access":
            raise credentials_exception
        if username not in VALID_ADMIN_USERS:
            raise credentials_exception
    except jwt.PyJWTError:
        raise credentials_exception

    # Проверяет отзыв токена в Redis по jti или по строке токена целиком.
    jti = payload.get("jti")
    is_revoked = False
    if get_redis_blacklist():
        try:
            check_jti = (get_redis_blacklist().exists(f"blacklist:{jti}") in (1, True, "1")) if jti else False
            check_tok = get_redis_blacklist().exists(f"blacklist:{token}") in (1, True, "1")
            if check_jti or check_tok:
                is_revoked = True
        except Exception as e:
            log_error(
                "Аутентификация",
                f"Предупреждение безопасности: сбой проверки черного списка в Redis: {e}",
            )
            if os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes") or os.getenv(
                "AUTH_FAIL_CLOSED", "false"
            ).lower() == "true":
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Authentication service temporarily unavailable",
                    headers={"WWW-Authenticate": "Bearer"},
                )
    else:
        log_warning(
            "Аутентификация",
            "Черный список Redis не инициализирован; проверка отзыва токена невозможна",
        )
        if os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes") or os.getenv(
            "AUTH_FAIL_CLOSED", "false"
        ).lower() == "true":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication service temporarily unavailable",
                headers={"WWW-Authenticate": "Bearer"},
            )

    if is_revoked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Извлекает роль и разрешения (SEC-07: никакой роли по умолчанию)
    raw_role = payload.get("role")
    if not raw_role:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing role in token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        role_enum = Role(str(raw_role).lower().strip())
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing role in token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    raw_perms = payload.get("permissions")
    if raw_perms and isinstance(raw_perms, list):
        perms = set()
        for p in raw_perms:
            try:
                perms.add(Permission(p))
            except ValueError:
                pass
    else:
        perms = ROLE_PERMISSIONS.get(role_enum, set()).copy()

    return CurrentUser(
        username=username,
        role=role_enum,
        permissions=perms,
        totp_verified=payload.get("amr") == ["pwd", "otp"],
    )


def verify_and_rotate_refresh_token(refresh_token: str) -> tuple[str, str]:
    """
    Проверяет refresh-токен, инвалидирует его в черном списке Redis (Refresh Token Rotation)
    и выпускает новую пару (access_token, refresh_token).
    Защищает от повторного использования токенов обновления (Reuse Detection).
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired refresh token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_access_token(refresh_token)
        username = payload.get("sub")
        token_type = payload.get("type")
        jti = payload.get("jti")
        if not username or username not in VALID_ADMIN_USERS or token_type != "refresh" or not jti:
            raise credentials_exception
    except jwt.PyJWTError:
        raise credentials_exception

    # Обнаружение повторного использования (Reuse Detection)
    if get_redis_blacklist():
        try:
            check_jti = (get_redis_blacklist().exists(f"blacklist:{jti}") in (1, True, "1")) if jti else False
            check_tok = get_redis_blacklist().exists(f"blacklist:{refresh_token}") in (
                1,
                True,
                "1",
            )
            if check_jti or check_tok:
                log_error(
                    "Безопасность",
                    f"Попытка повторного использования отозванного refresh-токена (jti={jti})! "
                    "Возможная компрометация сессии.",
                )
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Refresh token already used or revoked",
                    headers={"WWW-Authenticate": "Bearer"},
                )
        except HTTPException:
            raise
        except Exception as e:
            log_error(
                "Безопасность",
                f"Сбой проверки черного списка Redis при ротации refresh-токена: {e}",
            )
            if os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes") or os.getenv(
                "AUTH_FAIL_CLOSED", "false"
            ).lower() == "true":
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Authentication service temporarily unavailable",
                )

        # Инвалидирует использованный refresh-токен
        try:
            now_ts = int(datetime.now(UTC).timestamp())
            exp = payload.get("exp")
            ttl = max(1, exp - now_ts) if exp else get_settings().REFRESH_TOKEN_EXPIRE_DAYS * 86400
            get_redis_blacklist().setex(f"blacklist:{jti}", ttl, "rotated")
            get_redis_blacklist().setex(f"blacklist:{refresh_token}", ttl, "rotated")
        except Exception as e:
            log_error("Безопасность", f"Сбой инвалидации старого refresh-токена в Redis: {e}")
            if os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes") or os.getenv(
                "AUTH_FAIL_CLOSED", "false"
            ).lower() == "true":
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Authentication service temporarily unavailable",
                ) from e
    else:
        if os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes") or os.getenv(
            "AUTH_FAIL_CLOSED", "false"
        ).lower() == "true":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication service temporarily unavailable",
                headers={"WWW-Authenticate": "Bearer"},
            )
    role_str = payload.get("role")
    if not role_str or str(role_str).lower().strip() not in [r.value for r in Role]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing role in refresh token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    claims: dict[str, Any] = {"sub": username}
    if payload.get("amr") in (["pwd"], ["pwd", "otp"]):
        claims["amr"] = payload["amr"]
    new_access = create_access_token(data=claims, role=role_str)
    new_refresh = create_refresh_token(data=claims, role=role_str)
    return new_access, new_refresh


async def get_current_user(
    current_admin: Any = Depends(get_current_admin),
) -> CurrentUser:
    """
    Зависимость FastAPI для извлечения текущего пользователя.
    Поддерживает прямые вызовы get_current_admin, а также тестовые overrides.
    """
    if isinstance(current_admin, CurrentUser):
        return current_admin
    if isinstance(current_admin, dict):
        raw_role = current_admin.get("role")
        if not raw_role:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing role in token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            role_enum = Role(str(raw_role).lower().strip())
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing role in token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        perms = current_admin.get("permissions") or ROLE_PERMISSIONS.get(role_enum, set()).copy()
        return CurrentUser(
            username=str(current_admin.get("username", "admin")),
            role=role_enum,
            permissions=perms,
        )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_role(*required_roles: Role | str) -> Callable:
    """
    Фабрика зависимостей: проверяет, что роль текущего пользователя входит в список разрешенных.
    """
    valid_role_values = {r.value if isinstance(r, Role) else str(r).lower().strip() for r in required_roles}

    async def role_checker(
        user: CurrentUser = Depends(get_current_user),
    ) -> CurrentUser:
        if user.role.value not in valid_role_values:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: insufficient role privileges. Required one of: {sorted(list(valid_role_values))}",
            )
        return user

    return role_checker


def require_permission(*required_permissions: Permission | str) -> Callable:
    """
    Фабрика зависимостей: проверяет, что текущий пользователь обладает всеми требуемыми разрешениями.
    """
    perm_enums: list[Permission] = []
    for p in required_permissions:
        if isinstance(p, Permission):
            perm_enums.append(p)
        else:
            try:
                perm_enums.append(Permission(p))
            except ValueError:
                pass

    async def permission_checker(
        user: CurrentUser = Depends(get_current_user),
    ) -> CurrentUser:
        for perm in perm_enums:
            if not user.has_permission(perm):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Forbidden: missing required permission '{perm.value}'",
                )
        return user

    return permission_checker
