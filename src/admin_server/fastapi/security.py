import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import bcrypt
import jwt

try:
    import pyotp
except ImportError:
    pyotp = None
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer

try:
    import redis  # type: ignore
except ImportError:
    redis = None
try:
    from minio import sse as minio_sse  # type: ignore
except ImportError:
    minio_sse = None
from core.utils.console_logger import log_error, log_info, log_warning

try:
    from rbac import (
        ROLE_DESCRIPTIONS,  # noqa: F401
        ROLE_PERMISSIONS,
        CurrentUser,
        Permission,
        Role,
        get_permissions_for_role,  # noqa: F401
    )
except ImportError:
    from .rbac import (
        ROLE_DESCRIPTIONS,  # noqa: F401
        ROLE_PERMISSIONS,
        CurrentUser,
        Permission,
        Role,
        get_permissions_for_role,  # noqa: F401
    )

try:
    from src.common.crypto.zeroize import secure_zero_memory
except ImportError:
    try:
        from common.crypto.zeroize import secure_zero_memory
    except ImportError:
        def secure_zero_memory(target: Any) -> None:
            raise RuntimeError(
                "Модуль затирания ключей недоступен. Запуск без NIST SP 800-88 запрещён."
            )

try:
    from src.common.production_secrets import reject_known_placeholder_secrets
except ImportError:
    from common.production_secrets import reject_known_placeholder_secrets

VALID_ADMIN_USERS: set[str] = {"admin", "operator", "auditor"}

__all__ = [
    "ROLE_DESCRIPTIONS",
    "ROLE_PERMISSIONS",
    "CurrentUser",
    "Permission",
    "Role",
    "get_permissions_for_role",
]


class Settings:
    """
    Конфигурация параметров безопасности и аутентификации на основе асимметричного алгоритма RS256,
    2FA и шифрования данных при хранении.
    """

    ALGORITHM: str = "RS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))  # 15 минут вместо 12 часов
    REFRESH_TOKEN_EXPIRE_DAYS: int = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))  # 7 дней для refresh-токена
    ADMIN_PASSWORD_HASH: str = os.getenv("ADMIN_PASSWORD_HASH", "")
    OPERATOR_PASSWORD_HASH: str = os.getenv("OPERATOR_PASSWORD_HASH", "")
    AUDITOR_PASSWORD_HASH: str = os.getenv("AUDITOR_PASSWORD_HASH", "")

    def get_password_hash_for_user(self, username: str) -> str:
        """Возвращает хэш пароля для конкретного пользователя со строгой изоляцией учетных записей."""
        uname = (username or "").strip().lower()
        if uname == "admin":
            return self.ADMIN_PASSWORD_HASH
        elif uname == "operator":
            return self.OPERATOR_PASSWORD_HASH
        elif uname == "auditor":
            return self.AUDITOR_PASSWORD_HASH
        return ""
    ADMIN_TOTP_SECRET: str = os.getenv("ADMIN_TOTP_SECRET", "").strip()
    REQUIRE_2FA: bool = os.getenv("REQUIRE_2FA", "true").lower() in (
        "true",
        "1",
        "yes",
    )

    # Параметры шифрования при хранении (Data at Rest / AES-256-GCM / MinIO SSE)
    DATA_ENCRYPTION_KEY: str = os.getenv("DATA_ENCRYPTION_KEY", "").strip()
    MINIO_SSE_ENABLED: bool = os.getenv("MINIO_SSE_ENABLED", "true").lower() in (
        "true",
        "1",
        "yes",
    )
    MINIO_SSE_TYPE: str = os.getenv("MINIO_SSE_TYPE", "s3").lower().strip()
    MINIO_SSE_C_KEY: str = os.getenv("MINIO_SSE_C_KEY", "").strip()
    MINIO_KMS_SECRET_KEY: str = os.getenv("MINIO_KMS_SECRET_KEY", "").strip()

    # Параметры взаимного TLS (mTLS) и защиты сетевого трафика (In-Transit Encryption)
    REQUIRE_MTLS: bool = os.getenv("REQUIRE_MTLS", "true").lower() in (
        "true",
        "1",
        "yes",
    )
    ALLOWED_MTLS_SUBJECTS: list[str] = [
        s.strip() for s in os.getenv("ALLOWED_MTLS_SUBJECTS", "").split(",") if s.strip()
    ]
    ALLOWED_MTLS_ISSUERS: list[str] = [s.strip() for s in os.getenv("ALLOWED_MTLS_ISSUERS", "").split(",") if s.strip()]
    MINIO_SECURE: bool = os.getenv("MINIO_SECURE", "true").lower() in (
        "true",
        "1",
        "yes",
    )
    REDIS_SSL: bool = os.getenv("REDIS_SSL", "true").lower() in ("true", "1", "yes")
    STRICT_SECURITY: bool = os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes")
    POSTGRES_SSLMODE: str = os.getenv("POSTGRES_SSLMODE", "verify-full").strip()
    PROXY_INTERNAL_SECRET: str = os.getenv("PROXY_INTERNAL_SECRET", "").strip()

    AGENT_DIGITAL_BOOTSTRAP_TOKEN: str = os.getenv("AGENT_DIGITAL_BOOTSTRAP_TOKEN", "")
    AGENT_BANK_BOOTSTRAP_TOKEN: str = os.getenv("AGENT_BANK_BOOTSTRAP_TOKEN", "")
    AGENT_INVEST_BOOTSTRAP_TOKEN: str = os.getenv("AGENT_INVEST_BOOTSTRAP_TOKEN", "")
    AGENT_MAIN_BOOTSTRAP_TOKEN: str = os.getenv("AGENT_MAIN_BOOTSTRAP_TOKEN", "")

    PRIVATE_KEY: str = ""
    PUBLIC_KEY: str = ""
    SERVER_CERT: str = ""

    def __init__(self):
        self.load_keys()

    def load_keys(self) -> None:
        """
        Загружает или генерирует ключевую пару RSA (RS256) и сертификат X.509 сервера.
        Приоритет:
        1. Файлы по путям JWT_PRIVATE_KEY_PATH / JWT_PUBLIC_KEY_PATH / SERVER_CERT_PATH
        2. Строки PEM в переменных окружения JWT_PRIVATE_KEY / JWT_PUBLIC_KEY
        3. Стандартные пути PKI (/certs/admin_server.key, /certs/admin_server.crt и др.)
        4. Строгий отказ с RuntimeError при отсутствии ключей (Zero-Trust Production Fail-Fast)
        """
        priv_path = os.getenv("JWT_PRIVATE_KEY_PATH", "").strip()
        pub_path = os.getenv("JWT_PUBLIC_KEY_PATH", "").strip()
        priv_raw = os.getenv("JWT_PRIVATE_KEY", "").strip()
        pub_raw = os.getenv("JWT_PUBLIC_KEY", "").strip()

        priv_pem = ""
        pub_pem = ""

        # Кандидаты для поиска приватного ключа
        priv_candidates = [priv_path] if priv_path else []
        priv_candidates.extend(
            [
                os.getenv("SERVER_KEY_PATH", "").strip(),
                "/certs/admin_server.key",
                "./certs/admin_server.key",
                "certs/admin_server.key",
            ]
        )
        try:
            repo_certs = Path(__file__).resolve().parents[3] / "certs"
            priv_candidates.append(str(repo_certs / "admin_server.key"))
        except Exception:
            pass

        # 1. Приватный ключ из файла по пути JWT_PRIVATE_KEY_PATH или переменной окружения
        if priv_path and os.path.exists(priv_path):
            try:
                with open(priv_path, "r", encoding="utf-8") as f:
                    content = f.read().strip()
                    if "BEGIN RSA PRIVATE KEY" in content or "BEGIN PRIVATE KEY" in content:
                        priv_pem = content
            except Exception as e:
                log_error(
                    "Безопасность",
                    f"Не удалось прочитать приватный ключ из файла {priv_path}: {e}",
                )
        elif priv_raw:
            priv_pem = priv_raw.replace("\\n", "\n").strip()
        else:
            for cand in priv_candidates:
                if cand and os.path.exists(cand):
                    try:
                        with open(cand, "r", encoding="utf-8") as f:
                            content = f.read().strip()
                            if "BEGIN RSA PRIVATE KEY" in content or "BEGIN PRIVATE KEY" in content:
                                priv_pem = content
                                break
                    except Exception as e:
                        log_error(
                            "Безопасность",
                            f"Не удалось прочитать приватный ключ из файла {cand}: {e}",
                        )

        # Кандидаты для поиска публичного ключа и сертификата
        pub_candidates = [pub_path] if pub_path else []
        pub_candidates.extend(
            [
                os.getenv("SERVER_CERT_PATH", "").strip(),
                "/certs/admin_server.crt",
                "./certs/admin_server.crt",
                "certs/admin_server.crt",
                "/certs/admin_server.pub",
                "./certs/admin_server.pub",
                "certs/admin_server.pub",
            ]
        )
        try:
            repo_certs = Path(__file__).resolve().parents[3] / "certs"
            pub_candidates.append(str(repo_certs / "admin_server.crt"))
            pub_candidates.append(str(repo_certs / "admin_server.pub"))
        except Exception:
            pass

        # 2. Публичный ключ / Сертификат из файла по пути JWT_PUBLIC_KEY_PATH или переменной
        if pub_path and os.path.exists(pub_path):
            try:
                with open(pub_path, "r", encoding="utf-8") as f:
                    content = f.read().strip()
                    if "BEGIN CERTIFICATE" in content:
                        self.SERVER_CERT = content
                        c = x509.load_pem_x509_certificate(content.encode("utf-8"))
                        pub_pem = (
                            c.public_key()
                            .public_bytes(
                                encoding=serialization.Encoding.PEM,
                                format=serialization.PublicFormat.SubjectPublicKeyInfo,
                            )
                            .decode("utf-8")
                        )
                    elif "BEGIN PUBLIC KEY" in content or "BEGIN RSA PUBLIC KEY" in content:
                        pub_pem = content
            except Exception as e:
                log_error(
                    "Безопасность",
                    f"Не удалось прочитать публичный ключ из файла {pub_path}: {e}",
                )
        elif pub_raw:
            pub_pem = pub_raw.replace("\\n", "\n").strip()
            if "BEGIN CERTIFICATE" in pub_pem:
                self.SERVER_CERT = pub_pem
                try:
                    c = x509.load_pem_x509_certificate(pub_pem.encode("utf-8"))
                    pub_pem = (
                        c.public_key()
                        .public_bytes(
                            encoding=serialization.Encoding.PEM,
                            format=serialization.PublicFormat.SubjectPublicKeyInfo,
                        )
                        .decode("utf-8")
                    )
                except Exception as e:
                    log_error(
                        "Безопасность",
                        f"Не удалось извлечь публичный ключ из сертификата: {e}",
                    )
        elif priv_pem:
            try:
                loaded_priv = serialization.load_pem_private_key(priv_pem.encode("utf-8"), password=None)
                pub_pem = (
                    loaded_priv.public_key()
                    .public_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                    .decode("utf-8")
                )
            except Exception as e:
                log_error(
                    "Безопасность",
                    f"Не удалось извлечь публичный ключ из приватного ключа: {e}",
                )
        else:
            for cand in pub_candidates:
                if cand and os.path.exists(cand):
                    try:
                        with open(cand, "r", encoding="utf-8") as f:
                            content = f.read().strip()
                            if "BEGIN CERTIFICATE" in content:
                                self.SERVER_CERT = content
                                c = x509.load_pem_x509_certificate(content.encode("utf-8"))
                                pub_pem = (
                                    c.public_key()
                                    .public_bytes(
                                        encoding=serialization.Encoding.PEM,
                                        format=serialization.PublicFormat.SubjectPublicKeyInfo,
                                    )
                                    .decode("utf-8")
                                )
                                break
                            elif "BEGIN PUBLIC KEY" in content or "BEGIN RSA PUBLIC KEY" in content:
                                pub_pem = content
                                break
                    except Exception as e:
                        log_error(
                            "Безопасность",
                            f"Не удалось прочитать публичный ключ из файла {cand}: {e}",
                        )

        # 4. Если сертификат еще не загружен, проверяет наличие X.509 сертификата для сервера
        if not self.SERVER_CERT:
            for cand in pub_candidates:
                if cand and os.path.exists(cand):
                    try:
                        with open(cand, "r", encoding="utf-8") as f:
                            content = f.read().strip()
                            if "BEGIN CERTIFICATE" in content:
                                self.SERVER_CERT = content
                                break
                    except Exception:
                        pass

        # 5. Если ключи не настроены - генерация эфемерных ключей запрещена
        if not priv_pem or not pub_pem:
            raise RuntimeError(
                "Critical signing/encryption keys not configured: "
                "JWT private or public key missing (JWT_PRIVATE_KEY_PATH / JWT_PRIVATE_KEY)."
            )

        self.PRIVATE_KEY = priv_pem
        self.PUBLIC_KEY = pub_pem

    @property
    def SECRET_KEY(self) -> str:
        """Свойство обратной совместимости с функциями декодирования: возвращает публичный ключ."""
        return self.PUBLIC_KEY

    def is_2fa_enabled(self) -> bool:
        """Проверяет, включена ли обязательная двухфакторная аутентификация 2FA."""
        return bool(self.ADMIN_TOTP_SECRET or self.REQUIRE_2FA)

    def is_minio_sse_enabled(self) -> bool:
        """Проверяет, включено ли серверное шифрование MinIO SSE."""
        if self.MINIO_SSE_ENABLED:
            return True
        return bool(self.MINIO_KMS_SECRET_KEY or self.MINIO_SSE_C_KEY)

    def validate_production_env(self) -> None:
        """Проверяет обязательные секреты и файлы ключей перед боевым запуском.

        При STRICT_SECURITY=true дополнительно требует mTLS, 2FA, непустой
        секрет прокси и отклоняет известные плейсхолдеры из примера окружения.

        Вызывает:
            RuntimeError: Не хватает ключа, файл отсутствует или секрет совпадает
                с плейсхолдером.
        """
        missing = []
        has_priv = bool(os.getenv("JWT_PRIVATE_KEY") or os.getenv("JWT_PRIVATE_KEY_PATH"))
        if not has_priv:
            missing.append("JWT_PRIVATE_KEY или JWT_PRIVATE_KEY_PATH")

        # Физическая проверка файлов ключей на диске
        priv_path = os.getenv("JWT_PRIVATE_KEY_PATH", "").strip()
        if priv_path and not os.path.isfile(priv_path):
            missing.append(f"Файл JWT_PRIVATE_KEY_PATH не найден на диске: {priv_path}")

        # Проверка читаетости PEM приватного ключа
        if self.PRIVATE_KEY:
            try:
                from cryptography.hazmat.primitives import serialization

                serialization.load_pem_private_key(self.PRIVATE_KEY.encode("utf-8"), password=None)
            except Exception as e:
                missing.append(f"JWT_PRIVATE_KEY поврежден или не читается в формате PEM: {e}")
        elif has_priv:
            missing.append("JWT_PRIVATE_KEY не загружен")

        pub_path = os.getenv("JWT_PUBLIC_KEY_PATH", "").strip()
        if pub_path and not os.path.isfile(pub_path):
            missing.append(f"Файл JWT_PUBLIC_KEY_PATH не найден на диске: {pub_path}")

        server_cert_path = os.getenv("SERVER_CERT_PATH", "").strip()
        if server_cert_path and not os.path.isfile(server_cert_path):
            missing.append(f"Файл SERVER_CERT_PATH не найден на диске: {server_cert_path}")

        ca_cert_path = (os.getenv("ROOT_CA_CERT_PATH", "") or os.getenv("CA_CERT_PATH", "")).strip()
        if ca_cert_path and not os.path.isfile(ca_cert_path):
            missing.append(f"Файл ROOT_CA_CERT_PATH не найден на диске: {ca_cert_path}")

        for agent in ["DIGITAL", "BANK", "INVEST", "MAIN"]:
            if not getattr(self, f"AGENT_{agent}_BOOTSTRAP_TOKEN", None) and not os.getenv(
                f"AGENT_{agent}_BOOTSTRAP_TOKEN"
            ):
                missing.append(f"AGENT_{agent}_BOOTSTRAP_TOKEN")

        data_key = self.DATA_ENCRYPTION_KEY or os.getenv("DATA_ENCRYPTION_KEY", "")
        if not data_key:
            missing.append("DATA_ENCRYPTION_KEY (обязательно для шифрования данных при хранении / Data at Rest)")
        else:
            try:
                resolved_key = resolve_encryption_key(data_key)
                if len(resolved_key) != 32:
                    missing.append(f"DATA_ENCRYPTION_KEY должен быть ровно 32 байта (получено {len(resolved_key)})")
            except Exception as e:
                missing.append(f"DATA_ENCRYPTION_KEY невалиден: {e}")

        if missing:
            raise RuntimeError(f"Отсутствуют обязательные переменные окружения безопасности: {', '.join(missing)}")

        # Проверяет флаги и плейсхолдеры для true, 1 и yes, как и остальные флаги строгого режима.
        if _strict_security_enabled():
            if self.REQUIRE_MTLS is not True:
                raise RuntimeError("STRICT_SECURITY: REQUIRE_MTLS must be true")
            if self.REQUIRE_2FA is not True:
                raise RuntimeError("STRICT_SECURITY: REQUIRE_2FA must be true")

            reject_known_placeholder_secrets(
                extra={
                    "ADMIN_PASSWORD_HASH": str(getattr(self, "ADMIN_PASSWORD_HASH", "") or ""),
                    "ADMIN_TOTP_SECRET": str(getattr(self, "ADMIN_TOTP_SECRET", "") or ""),
                    "DATA_ENCRYPTION_KEY": str(getattr(self, "DATA_ENCRYPTION_KEY", "") or ""),
                    "MINIO_KMS_SECRET_KEY": str(getattr(self, "MINIO_KMS_SECRET_KEY", "") or ""),
                    "MINIO_SSE_C_KEY": str(getattr(self, "MINIO_SSE_C_KEY", "") or ""),
                }
            )

            proxy_secret = os.getenv("PROXY_INTERNAL_SECRET", "").strip()
            if not proxy_secret:
                raise RuntimeError("STRICT_SECURITY: PROXY_INTERNAL_SECRET must be set")

        if not self.ADMIN_TOTP_SECRET:
            log_info(
                "Безопасность",
                "ADMIN_TOTP_SECRET не задан в .env. Сервер ожидает загрузку секрета "
                "из зашифрованной базы данных или первичную привязку 2FA (onboarding).",
            )

    def get_bootstrap_token(self, agent_name: str) -> str | None:
        """Возвращает bootstrap-токен для указанного агента."""
        tokens = {
            "digital": self.AGENT_DIGITAL_BOOTSTRAP_TOKEN,
            "bank": self.AGENT_BANK_BOOTSTRAP_TOKEN,
            "invest": self.AGENT_INVEST_BOOTSTRAP_TOKEN,
            "main": self.AGENT_MAIN_BOOTSTRAP_TOKEN,
        }
        return tokens.get(agent_name)


settings = Settings()

# Настройка Redis для JWT Blacklist
REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD", "")
REDIS_SSL_CA = os.getenv("REDIS_SSL_CA_CERTS", "/certs/ca.crt")

try:
    if redis is not None:
        from src.common.redis_factory import redis_connection_kwargs

        redis_kwargs = redis_connection_kwargs(
            REDIS_HOST,
            REDIS_PORT,
            REDIS_PASSWORD,
            use_ssl=settings.REDIS_SSL,
            ca_file=REDIS_SSL_CA,
        )
        redis_blacklist = redis.Redis(**redis_kwargs)
        try:
            redis_blacklist.ping()
        except Exception:
            redis_blacklist = None
    else:
        redis_blacklist = None
except Exception as e:
    log_error(
        "Аутентификация",
        f"Не удалось инициализировать клиент Redis для черного списка: {e}",
    )
    redis_blacklist = None

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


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
    expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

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
    encoded_jwt = jwt.encode(to_encode, settings.PRIVATE_KEY, algorithm=settings.ALGORITHM)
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
    expire = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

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
    encoded_jwt = jwt.encode(to_encode, settings.PRIVATE_KEY, algorithm=settings.ALGORITHM)
    return encoded_jwt


def decode_access_token(token: str) -> dict:
    """Декодирует и валидирует токен публичным RSA-ключом (RS256), защищая от подделки и подмены алгоритма."""
    return jwt.decode(
        token,
        settings.PUBLIC_KEY,
        algorithms=[settings.ALGORITHM],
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
    if redis_blacklist:
        try:
            check_jti = (redis_blacklist.exists(f"blacklist:{jti}") in (1, True, "1")) if jti else False
            check_tok = redis_blacklist.exists(f"blacklist:{token}") in (1, True, "1")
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
    if redis_blacklist:
        try:
            check_jti = (redis_blacklist.exists(f"blacklist:{jti}") in (1, True, "1")) if jti else False
            check_tok = redis_blacklist.exists(f"blacklist:{refresh_token}") in (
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
            ttl = max(1, exp - now_ts) if exp else settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
            redis_blacklist.setex(f"blacklist:{jti}", ttl, "rotated")
            redis_blacklist.setex(f"blacklist:{refresh_token}", ttl, "rotated")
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


def calculate_key_fingerprint(public_key_pem: str) -> str:
    """Вычисляет SHA-256 отпечаток публичного ключа для идентификации и аудита."""
    try:
        clean_pem = public_key_pem.strip()
        digest = hashlib.sha256(clean_pem.encode("utf-8")).hexdigest()
        return f"sha256:{digest[:16]}"
    except Exception:
        return "sha256:unknown"


def generate_key_id(agent_name: str, public_key_pem: str) -> str:
    """Генерирует уникальный идентификатор ключа (Key ID / kid) на основе имени и хэша ключа."""
    digest = hashlib.sha256(public_key_pem.strip().encode("utf-8")).hexdigest()[:12]
    return f"{agent_name}-{digest}"


# Локальное хранилище отозванных сертификатов и ключей для тестов и отказоустойчивости при сбое Redis
_revoked_certs_memory: set[str] = set()


def _strict_security_enabled() -> bool:
    """Сообщает, включён ли строгий режим безопасности.

    Возвращает:
        True, если STRICT_SECURITY не задан или равен истине.
    """
    return os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes")


def _redis_unavailable(detail: str, cause: Exception | None = None) -> HTTPException:
    """Собирает отказ, когда Redis не подтвердил отзыв.

    Аргументы:
        detail: Текст ответа клиенту.
        cause: Исходная ошибка Redis.

    Возвращает:
        HTTP 503. Исключение ещё не выброшено.
    """
    error = HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=detail)
    if cause is not None:
        error.__cause__ = cause
    return error


def revoke_agent_key_in_redis(
    agent_name: str,
    kid: str | None = None,
    ttl_seconds: int = 86400 * 90,
    redis_conn=None,
) -> None:
    """Записывает отзыв ключа агента в Redis и в локальную память.

    Аргументы:
        agent_name: Имя агента. Пустая строка не создаёт ключ агента.
        kid: Идентификатор конкретного ключа. Пустое значение отзывает агента целиком.
        ttl_seconds: Срок записи в Redis, в секундах.
        redis_conn: Клиент Redis. Без него берётся общий клиент процесса.

    Вызывает:
        HTTPException: Строгий режим включён, а Redis не записал отзыв.

    Побочные эффекты:
        Пишет ключи revoked:agent и revoked:agent_key и публикует security:revocations.
    """
    client = redis_conn or redis_blacklist
    a_clean = agent_name.strip().lower() if agent_name else ""
    if a_clean:
        _revoked_certs_memory.add(f"agent:{a_clean}")
    if kid:
        _revoked_certs_memory.add(f"agent_key:{kid}")
    if client is None:
        if _strict_security_enabled():
            raise _redis_unavailable("Отзыв ключа агента не записан: Redis недоступен")
        return
    try:
        if kid:
            client.setex(f"revoked:agent_key:{kid}", ttl_seconds, "revoked")
            try:
                client.publish("security:revocations", f"agent_key:{kid}")
            except Exception as publish_error:
                log_warning("Безопасность", f"Сбой публикации в Redis PubSub: {publish_error}")
        if a_clean:
            client.setex(f"revoked:agent:{a_clean}", ttl_seconds, "revoked")
            try:
                client.publish("security:revocations", f"agent:{a_clean}")
            except Exception as publish_error:
                log_warning("Безопасность", f"Сбой публикации в Redis PubSub: {publish_error}")
    except Exception as error:
        log_error("Безопасность", f"Ошибка сохранения отзыва ключа агента в Redis: {error}")
        if _strict_security_enabled():
            raise _redis_unavailable("Отзыв ключа агента не записан", error) from error


def is_agent_key_revoked_in_redis(agent_name: str, kid: str | None = None, redis_conn=None) -> bool:
    """Проверяет отзыв ключа агента в памяти процесса и в Redis.

    Аргументы:
        agent_name: Имя агента.
        kid: Идентификатор ключа. Пустое значение проверяет только агента.
        redis_conn: Клиент Redis. Без него берётся общий клиент процесса.

    Возвращает:
        True, если агент или ключ есть в списке отзыва.

    Вызывает:
        HTTPException: Строгий режим включён, а Redis не ответил на проверку.
    """
    a_clean = agent_name.strip().lower() if agent_name else ""
    if kid and f"agent_key:{kid}" in _revoked_certs_memory:
        return True
    if a_clean and f"agent:{a_clean}" in _revoked_certs_memory:
        return True
    client = redis_conn or redis_blacklist
    if client is None:
        if _strict_security_enabled():
            raise _redis_unavailable("Проверка отзыва ключа агента недоступна")
        return False
    try:
        if kid and client.exists(f"revoked:agent_key:{kid}") in (1, True, "1"):
            return True
        if a_clean and client.exists(f"revoked:agent:{a_clean}") in (1, True, "1"):
            return True
    except Exception as error:
        log_warning("Безопасность", f"Ошибка проверки отзыва агента в Redis: {error}")
        if _strict_security_enabled():
            raise _redis_unavailable("Проверка отзыва ключа агента недоступна", error) from error
    return False


def unrevoke_agent_key_in_redis(agent_name: str, kid: str | None = None, redis_conn=None) -> None:
    """Снимает блокировку агента или ключа в памяти процесса и в Redis.

    Аргументы:
        agent_name: Имя агента.
        kid: Идентификатор ключа. Пустое значение снимает отзыв агента целиком.
        redis_conn: Клиент Redis. Без него берётся общий клиент процесса.

    Вызывает:
        HTTPException: Строгий режим включён, а Redis не снял отзыв.

    Побочные эффекты:
        Удаляет ключи revoked:agent и revoked:agent_key.
    """
    client = redis_conn or redis_blacklist
    a_clean = agent_name.strip().lower() if agent_name else ""
    if a_clean:
        _revoked_certs_memory.discard(f"agent:{a_clean}")
    if kid:
        _revoked_certs_memory.discard(f"agent_key:{kid}")
    if client is None:
        if _strict_security_enabled():
            raise _redis_unavailable("Снятие отзыва ключа агента не записано: Redis недоступен")
        return
    try:
        if a_clean:
            client.delete(f"revoked:agent:{a_clean}")
            try:
                client.publish("security:revocations", f"unrevoked:agent:{a_clean}")
            except Exception as publish_error:
                log_warning("Безопасность", f"Сбой публикации в Redis PubSub: {publish_error}")
        if kid:
            client.delete(f"revoked:agent_key:{kid}")
            try:
                client.publish("security:revocations", f"unrevoked:agent_key:{kid}")
            except Exception as publish_error:
                log_warning("Безопасность", f"Сбой публикации в Redis PubSub: {publish_error}")
    except Exception as error:
        log_warning("Безопасность", f"Ошибка снятия блокировки агента в Redis: {error}")
        if _strict_security_enabled():
            raise _redis_unavailable("Снятие отзыва ключа агента не записано", error) from error


async def run_revocation_listener(redis_client_instance=None):
    """
    Фоновый асинхронный подписчик на Redis-канал 'security:revocations'.
    Обеспечивает мгновенную (0 секунд) синхронизацию кэша _revoked_certs_memory при отзывах/восстановлениях.
    """
    client = redis_client_instance or redis_blacklist
    if not client:
        return
    pubsub = None
    try:
        import asyncio

        pubsub = client.pubsub()
        pubsub.subscribe("security:revocations")
        while True:
            msg = await asyncio.to_thread(pubsub.get_message, ignore_subscribe_messages=True, timeout=0.5)
            if msg and msg.get("type") == "message":
                data = msg.get("data")
                if isinstance(data, bytes):
                    data = data.decode("utf-8")
                if isinstance(data, str):
                    if data.startswith("unrevoked:"):
                        key = data.replace("unrevoked:", "")
                        _revoked_certs_memory.discard(key)
                    else:
                        _revoked_certs_memory.add(data)
            await asyncio.sleep(0.5)
    except asyncio.CancelledError:
        pass
    except Exception as e:
        log_warning("PKI", f"Фоновый слушатель отзывов Redis завершил работу: {e}")
    finally:
        if pubsub is not None:
            try:
                pubsub.close()
            except Exception:
                pass


def verify_agent_jwt(token: str, public_key: str, expected_kid: str | None = None) -> dict | None:
    """Проверяет подпись JWT-токена агента по алгоритму RS256 с валидацией kid и обязательным exp."""
    try:
        if expected_kid:
            unverified_headers = jwt.get_unverified_header(token)
            token_kid = unverified_headers.get("kid")
            if token_kid and token_kid != expected_kid:
                log_warning(
                    "Аутентификация",
                    f"Несовпадение Key ID: в токене {token_kid}, ожидался {expected_kid}",
                )
                return None
        payload = jwt.decode(token, public_key, algorithms=["RS256"], options={"require": ["exp"]})
        return payload
    except Exception as e:
        log_warning("Аутентификация", f"Сбой проверки JWT-токена агента: {e}")
        return None


def generate_totp_secret() -> str:
    """Генерирует криптографически стойкий 160-битный base32-секрет для TOTP (RFC 6238)."""
    try:
        if pyotp is not None:
            return pyotp.random_base32()
    except Exception:
        pass
    raw_bytes = secrets.token_bytes(20)
    return base64.b32encode(raw_bytes).decode("utf-8").rstrip("=")


def get_totp_uri(secret: str, username: str = "admin", issuer: str = "Financial-AI-Agent") -> str:
    """Формирует URI otpauth://totp/... для сканирования QR-кода в Google Authenticator / FreeOTP."""
    try:
        if pyotp is not None:
            return pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)
    except Exception:
        pass
    import urllib.parse

    encoded_issuer = urllib.parse.quote(issuer)
    encoded_username = urllib.parse.quote(username)
    return (
        f"otpauth://totp/{encoded_issuer}:{encoded_username}?"
        f"secret={secret}&issuer={encoded_issuer}&algorithm=SHA1&digits=6&period=30"
    )


def verify_totp_code(secret: str, code: str, window: int = 1) -> bool:
    """
    Проверяет 6-значный одноразовый TOTP код (RFC 6238) с окном дрейфа времени ±30 сек.
    Поддерживает pyotp, а также стандартный алгоритм RFC 6238.
    """
    if not secret or not code:
        return False
    code = code.strip()
    if len(code) != 6 or not code.isdigit():
        return False

    # 1. Попытка через pyotp
    try:
        if pyotp is not None:
            totp = pyotp.TOTP(secret)
            if totp.verify(code, valid_window=window):
                return True
    except Exception:
        pass

    # 2. Стандартный алгоритм RFC 6238 (HMAC-SHA1)
    try:
        now = time.time()
        time_step = 30
        digits = 6
        padding = "=" * ((8 - len(secret) % 8) % 8)
        key = base64.b32decode((secret + padding).upper(), casefold=True)
        current_counter = int(now // time_step)
        for drift in range(-window, window + 1):
            counter = current_counter + drift
            msg = struct.pack(">Q", counter)
            h = hmac.new(key, msg, hashlib.sha1).digest()
            offset = h[19] & 0x0F
            token_val = (struct.unpack(">I", h[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
            expected_code = f"{token_val:0{digits}d}"
            if hmac.compare_digest(expected_code, code):
                return True
    except Exception:
        return False

    return False


def generate_qr_svg(uri: str) -> str:
    """Генерирует SVG-изображение QR-кода для безопасного отображения в интерфейсе без сторонних CDN."""
    try:
        import io

        import qrcode
        import qrcode.image.svg

        factory = qrcode.image.svg.SvgPathImage
        img = qrcode.make(uri, image_factory=factory)
        stream = io.BytesIO()
        img.save(stream)
        return stream.getvalue().decode("utf-8")
    except Exception as e:
        log_warning("2FA", f"Не удалось сгенерировать QR SVG: {e}")
        return ""


# Временное состояние для первичной настройки 2FA (onboarding)
_pending_totp_cache: dict[str, tuple[str, float]] = {}


def set_pending_totp_secret(username: str, secret: str, ttl_seconds: int = 300, redis_conn=None) -> None:
    """Сохраняет временный TOTP-секрет для первичной привязки в Redis и локальный кэш."""
    client = redis_conn or redis_blacklist
    if client:
        try:
            client.setex(f"auth:2fa_pending:{username}", ttl_seconds, secret)
        except Exception as e:
            log_warning("2FA", f"Не удалось сохранить временный TOTP-секрет в Redis: {e}")
    _pending_totp_cache[username] = (secret, time.time() + ttl_seconds)


def get_pending_totp_secret(username: str, redis_conn=None) -> str | None:
    """Извлекает временный TOTP-секрет из Redis или локального кэша, если срок действия не истек."""
    client = redis_conn or redis_blacklist
    if client:
        try:
            val = client.get(f"auth:2fa_pending:{username}")
            if val is not None:
                if isinstance(val, bytes):
                    return val.decode("utf-8")
                return str(val)
        except Exception as e:
            log_warning("2FA", f"Не удалось получить временный TOTP-секрет из Redis: {e}")

    cached = _pending_totp_cache.get(username)
    if cached:
        secret, expires_at = cached
        if time.time() <= expires_at:
            return secret
        else:
            _pending_totp_cache.pop(username, None)
    return None


def clear_pending_totp_secret(username: str, redis_conn=None) -> None:
    """Удаляет временный TOTP-секрет после успешной валидации или истечения времени."""
    client = redis_conn or redis_blacklist
    if client:
        try:
            client.delete(f"auth:2fa_pending:{username}")
        except Exception as e:
            log_warning("2FA", f"Не удалось удалить временный TOTP-секрет из Redis: {e}")
    _pending_totp_cache.pop(username, None)


# --- ШИФРОВАНИЕ ДАННЫХ ПРИ ХРАНЕНИИ (DATA AT REST / AES-256-GCM / MINIO SSE) ---


MAGIC_ENCRYPTION_V1 = b"ENC1"
MAGIC_ENCRYPTION_V2_PREFIX = b"ENC2:"
DEFAULT_KEY_ID = "default"


def derive_key(
    passphrase: str | bytes,
    salt: bytes | None = None,
    method: str = "pbkdf2",
    iterations: int = 100_000,
) -> bytes:
    """
    Усиленная деривация 256-битного мастер-ключа шифрования через PBKDF2 / HKDF (SEC-26)
    с обратной совместимостью для legacy ключей (метод 'sha256' или 'legacy').
    """
    if isinstance(passphrase, str):
        passphrase = passphrase.encode("utf-8")

    if method in ("sha256", "legacy"):
        return hashlib.sha256(passphrase).digest()

    effective_salt = salt or b"financial-mas-data-encryption-salt-v1"

    if method == "hkdf":
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=effective_salt,
            info=b"data-at-rest-encryption",
        )
        return hkdf.derive(passphrase)

    # Default: PBKDF2
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=effective_salt,
        iterations=iterations,
    )
    return kdf.derive(passphrase)


def resolve_encryption_key(key: bytes | str | None = None) -> bytes:
    """
    Разрешает и валидирует 256-битный (32-байтный) ключ шифрования AES-GCM.
    Принимает:
      - bytes (ровно 32 байта)
      - hex-строку (64 символа)
      - base64-строку (32 декодированных байта)
      - произвольную строку (деривация через derive_key / SHA-256)
      - None (берется из settings.DATA_ENCRYPTION_KEY или DATA_ENCRYPTION_KEY в окружении)
    """
    if key is None:
        raw_key = settings.DATA_ENCRYPTION_KEY or os.getenv("DATA_ENCRYPTION_KEY", "")
        if not raw_key:
            raise RuntimeError(
                "Critical signing/encryption keys not configured: "
                "DATA_ENCRYPTION_KEY is required for Data at Rest encryption."
            )
        key = raw_key

    if isinstance(key, (bytes, bytearray)):
        if len(key) == 32:
            return bytes(key)
        raise ValueError(f"Ключ шифрования (bytes) должен быть ровно 32 байта (256 бит), получено {len(key)}")

    if isinstance(key, str):
        key = key.strip()
        if not key:
            raise ValueError("Ключ шифрования не может быть пустой строкой")
        # 1. Попытка распарсить как 64-символьный hex
        if len(key) == 64:
            try:
                candidate = bytes.fromhex(key)
                if len(candidate) == 32:
                    return candidate
            except ValueError:
                pass
        # 2. Попытка распарсить как Base64
        try:
            candidate = base64.b64decode(key)
            if len(candidate) == 32:
                return candidate
        except Exception:
            pass
        # 3. Если длина ровно 32 символа в ASCII
        encoded = key.encode("utf-8")
        if len(encoded) == 32:
            return encoded
        # 4. Деривация через derive_key для произвольной кодовой фразы (обратная совместимость с SHA-256)
        derivation_method = os.getenv("KEY_DERIVATION_METHOD", "sha256").lower()
        return derive_key(encoded, method=derivation_method)

    raise TypeError(f"Неподдерживаемый тип ключа шифрования: {type(key).__name__}")


def encrypt_data_at_rest(
    data: bytes | str,
    key: bytes | str | None = None,
    associated_data: bytes | None = None,
    kid: str | None = None,
) -> bytes:
    """
    Шифрует данные для безопасного хранения в БД/томах с использованием AES-256-GCM.

    Формат зашифрованного пакета (Envelope):
    - При указании kid (SEC-11): b"ENC2:" + kid.encode() + b":" + Nonce(12) + Ciphertext + Tag(16)
    - Legacy формат (по умолчанию без kid): [4 байта: MAGIC 'ENC1'] +
      [12 байтов: случайный Nonce/IV] + [Зашифрованные данные + 16 байт Auth Tag]
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    elif not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"Ожидались bytes или str, получено: {type(data).__name__}")

    resolved_key = resolve_encryption_key(key)
    key_buffer = bytearray(resolved_key)
    nonce = os.urandom(12)
    try:
        aesgcm = AESGCM(bytes(key_buffer))
        ciphertext_and_tag = aesgcm.encrypt(nonce, bytes(data), associated_data)
    finally:
        secure_zero_memory(key_buffer)
    if kid is not None:
        return MAGIC_ENCRYPTION_V2_PREFIX + kid.encode("utf-8") + b":" + nonce + ciphertext_and_tag
    return MAGIC_ENCRYPTION_V1 + nonce + ciphertext_and_tag


def decrypt_data_at_rest(
    encrypted_payload: bytes,
    key: bytes | str | None = None,
    associated_data: bytes | None = None,
) -> bytes:
    """
    Расшифровывает данные с проверкой аутентичности и целостности (AEAD AES-256-GCM).
    Поддерживает формат ENC2 с Key ID (KID) и унаследованный формат ENC1.
    Бросает ValueError при несовпадении тега, повреждении данных или неверном ключе.
    """
    if not isinstance(encrypted_payload, (bytes, bytearray)):
        raise TypeError(f"Ожидались bytes, получено: {type(encrypted_payload).__name__}")

    if encrypted_payload.startswith(MAGIC_ENCRYPTION_V2_PREFIX):
        prefix_len = len(MAGIC_ENCRYPTION_V2_PREFIX)
        delim_idx = encrypted_payload.find(b":", prefix_len)
        if delim_idx == -1:
            raise ValueError("Зашифрованные данные ENC2 повреждены: отсутствует разделитель Key ID.")
        rest = encrypted_payload[delim_idx + 1 :]
        min_rest_len = 12 + 16  # Nonce (12) + Tag (16)
        if len(rest) < min_rest_len:
            raise ValueError("Зашифрованные данные повреждены: длина пакета меньше минимально допустимой.")
        nonce = rest[:12]
        ciphertext_and_tag = rest[12:]
    elif encrypted_payload.startswith(MAGIC_ENCRYPTION_V1):
        min_len = len(MAGIC_ENCRYPTION_V1) + 12 + 16  # Magic (4) + Nonce (12) + Tag (16)
        if len(encrypted_payload) < min_len:
            raise ValueError("Зашифрованные данные повреждены: длина пакета меньше минимально допустимой.")
        header_len = len(MAGIC_ENCRYPTION_V1)
        nonce = encrypted_payload[header_len : header_len + 12]
        ciphertext_and_tag = encrypted_payload[header_len + 12 :]
    else:
        min_len = len(MAGIC_ENCRYPTION_V1) + 12 + 16
        if len(encrypted_payload) < min_len:
            raise ValueError("Зашифрованные данные повреждены: длина пакета меньше минимально допустимой.")
        raise ValueError("Неподдерживаемый формат шифрования или отсутствующий заголовок ENC1/ENC2.")

    resolved_key = resolve_encryption_key(key)
    key_buffer = bytearray(resolved_key)
    try:
        aesgcm = AESGCM(bytes(key_buffer))
        return aesgcm.decrypt(nonce, ciphertext_and_tag, associated_data)
    except Exception as e:
        raise ValueError(
            "Ошибка расшифровки данных: неверный ключ, поврежденный шифротекст или несовпадение тега аутентификации."
        ) from e
    finally:
        secure_zero_memory(key_buffer)


def encrypt_text_at_rest(
    text: str,
    key: bytes | str | None = None,
    associated_data: bytes | None = None,
    kid: str | None = None,
) -> str:
    """Шифрует строковые данные и возвращает безопасную Base64url-строку (поддерживает KID)."""
    raw_cipher = encrypt_data_at_rest(text.encode("utf-8"), key=key, associated_data=associated_data, kid=kid)
    return base64.urlsafe_b64encode(raw_cipher).decode("ascii")


def decrypt_text_at_rest(
    encrypted_b64: str,
    key: bytes | str | None = None,
    associated_data: bytes | None = None,
) -> str:
    """Расшифровывает Base64url-строку и возвращает исходный UTF-8 текст."""
    if not isinstance(encrypted_b64, str):
        raise TypeError(f"Ожидалась строка Base64, получено: {type(encrypted_b64).__name__}")
    try:
        raw_cipher = base64.urlsafe_b64decode(encrypted_b64.encode("ascii"))
    except Exception as e:
        raise ValueError("Некорректная Base64 строка зашифрованных данных.") from e
    decrypted_bytes = decrypt_data_at_rest(raw_cipher, key=key, associated_data=associated_data)
    return decrypted_bytes.decode("utf-8")


def get_minio_sse(sse_type: str | None = None, customer_key: bytes | str | None = None):
    """
    Возвращает объект ServerSideEncryption (SSE-S3 или SSE-C) для MinIO client.
    Обеспечивает шифрование объектов в объектном хранилище MinIO при хранении (Data at Rest).
    """
    if sse_type is None and not settings.is_minio_sse_enabled():
        return None

    target_type = (sse_type or settings.MINIO_SSE_TYPE or "s3").lower().strip()
    if target_type in ("none", "disabled", "false"):
        return None

    sse_mod = None
    try:
        import minio.sse as actual_sse

        sse_mod = actual_sse
    except Exception:
        sse_mod = minio_sse

    if sse_mod is None or not hasattr(sse_mod, "SseS3"):
        log_warning(
            "MinIO SSE",
            "Модуль minio.sse недоступен, Server-Side Encryption отключено.",
        )
        return None

    if target_type == "ssec":
        key_source = customer_key or settings.MINIO_SSE_C_KEY or settings.DATA_ENCRYPTION_KEY
        if not key_source:
            log_warning(
                "MinIO SSE",
                "Ключ SSE-C не настроен, переключение на стандартный SSE-S3.",
            )
            return sse_mod.SseS3()
        key_32 = resolve_encryption_key(key_source)
        return sse_mod.SseCustomerKey(key_32)

    # По умолчанию SSE-S3 (AES-256)
    return sse_mod.SseS3()


def extract_cn_from_subject(subject: str | None) -> str | None:
    """Извлекает Common Name (CN) из строки Subject сертификата (например, 'CN=admin-client,O=FinancialAI')."""
    if not subject:
        return None
    match = re.search(r"(?:^|[\/,\s])CN\s*=\s*([^,\/]+)", subject, re.IGNORECASE)
    if match:
        return match.group(1).strip()
    return None


def parse_mtls_client_certificate(request: Request) -> dict[str, Any]:
    """
    Извлекает и нормализует метаданные mTLS клиентского сертификата из HTTP-заголовков reverse proxy (Caddy/Nginx).
    Обеспечивает валидацию X-Proxy-Secret для исключения спуфинга mTLS-заголовков внутри сети.
    """
    proxy_secret = os.getenv("PROXY_INTERNAL_SECRET", "").strip() or settings.PROXY_INTERNAL_SECRET.strip()
    client_secret = request.headers.get("x-proxy-secret", "").strip()
    if (
        not proxy_secret
        or not client_secret
        or not hmac.compare_digest(client_secret, proxy_secret)
    ):
        return {
            "verified": False,
            "raw_verify_status": "UNTRUSTED_PROXY",
            "subject": None,
            "issuer": None,
            "serial": None,
            "fingerprint": None,
            "common_name": None,
            "is_present": False,
        }

    verify_header = request.headers.get("x-client-cert-verify", "").strip()
    # Caddy передает "SUCCESS" или статус верификации
    is_verified = verify_header.upper() in ("SUCCESS", "TRUE", "1")

    subject = request.headers.get("x-client-cert-subject", "").strip() or None
    issuer = request.headers.get("x-client-cert-issuer", "").strip() or None
    serial = request.headers.get("x-client-cert-serial", "").strip() or None
    fingerprint = request.headers.get("x-client-cert-fingerprint", "").strip() or None

    common_name = extract_cn_from_subject(subject) if subject else None

    return {
        "verified": is_verified,
        "raw_verify_status": verify_header or "NONE",
        "subject": subject,
        "issuer": issuer,
        "serial": serial,
        "fingerprint": fingerprint,
        "common_name": common_name,
        "is_present": bool(verify_header and verify_header.upper() != "NONE"),
    }


# Локальное хранилище отозванных сертификатов для тестов и отказоустойчивости при сбое Redis
# (Инициализировано выше перед функциями отзыва агентов)


def revoke_certificate_in_redis(
    serial: str | None = None,
    fingerprint: str | None = None,
    ttl_seconds: int = 86400 * 365,
    redis_conn=None,
    reason: str | None = None,
    agent_id: str | None = None,
) -> None:
    """Записывает отзыв сертификата в память процесса и в Redis.

    Аргументы:
        serial: Серийный номер в десятичной или шестнадцатеричной записи.
        fingerprint: Отпечаток сертификата.
        ttl_seconds: Срок записи в Redis, в секундах.
        redis_conn: Клиент Redis. Без него берётся общий клиент процесса.
        reason: Причина отзыва. В ключ Redis не пишется, её сохраняет журнал аудита.
        agent_id: Идентификатор агента или CN.

    Вызывает:
        HTTPException: Строгий режим включён, а Redis не записал отзыв.

    Побочные эффекты:
        Пишет ключи ``revoked:cert`` и ``revoked:agent`` и публикует ``security:revocations``.
    """
    client = redis_conn or redis_blacklist
    if reason:
        log_warning("PKI", f"Причина отзыва сертификата: {reason}")
    publications: list[tuple[str, str]] = []
    if serial:
        s_clean = str(serial).strip().lower()
        _revoked_certs_memory.add(f"serial:{s_clean}")
        publications.append((f"revoked:cert:serial:{s_clean}", f"serial:{s_clean}"))
        publications.append((f"revoked:cert:{s_clean}", f"serial:{s_clean}"))
        try:
            hex_val = format(int(s_clean, 0), "x")
        except ValueError:
            hex_val = ""
        if hex_val:
            _revoked_certs_memory.add(f"serial:{hex_val}")
            publications.append((f"revoked:cert:serial:{hex_val}", f"serial:{hex_val}"))
    if fingerprint:
        fp_clean = str(fingerprint).strip().lower()
        _revoked_certs_memory.add(f"fp:{fp_clean}")
        publications.append((f"revoked:cert:fp:{fp_clean}", f"fp:{fp_clean}"))
        publications.append((f"revoked:cert:{fp_clean}", f"fp:{fp_clean}"))
    if agent_id:
        a_clean = str(agent_id).strip().lower()
        _revoked_certs_memory.add(f"agent:{a_clean}")
        publications.append((f"revoked:agent:{a_clean}", f"agent:{a_clean}"))
    if client is None:
        if _strict_security_enabled() and publications:
            raise _redis_unavailable("Отзыв сертификата не записан: Redis недоступен")
        return
    try:
        for redis_key, channel in publications:
            client.setex(redis_key, ttl_seconds, "revoked")
            try:
                client.publish("security:revocations", channel)
            except Exception as publish_error:
                log_warning("PKI", f"Сбой публикации отзыва сертификата в Redis: {publish_error}")
    except Exception as error:
        log_warning("PKI", f"Не удалось сохранить отзыв сертификата в Redis: {error}")
        if _strict_security_enabled():
            raise _redis_unavailable("Отзыв сертификата не записан", error) from error


def _certificate_revocation_key_exists(client, key: str, *, require_redis: bool) -> bool:
    """Проверяет ответ Redis для ключа отзыва, отклоняя неоднозначное значение в строгом вызове."""
    result = client.exists(key)
    if require_redis and (not isinstance(result, (int, bool)) or result not in (0, 1)):
        raise ValueError("Некорректный ответ Redis для ключа отзыва")
    return result in (1, True, "1")


def is_certificate_revoked_in_redis(
    serial: str | None = None,
    fingerprint: str | None = None,
    agent_id: str | None = None,
    redis_conn=None,
    *,
    require_redis: bool = False,
) -> bool:
    """
    Проверяет статус отзыва сертификата по серийному номеру (dec/hex), отпечатку и/или идентификатору агента/CN.
    """
    client = redis_conn or redis_blacklist
    if serial:
        s_clean = str(serial).strip().lower()
        if f"serial:{s_clean}" in _revoked_certs_memory:
            return True
        if client:
            try:
                if _certificate_revocation_key_exists(
                    client, f"revoked:cert:serial:{s_clean}", require_redis=require_redis
                ) or _certificate_revocation_key_exists(
                    client, f"revoked:cert:{s_clean}", require_redis=require_redis
                ):
                    return True
            except Exception as e:
                log_warning("PKI", f"Ошибка проверки отзыва сертификата в Redis: {e}")
                if require_redis or _strict_security_enabled():
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Проверка отзыва сертификата недоступна",
                    ) from e
        try:
            val = int(s_clean, 0)
            hex_val = format(val, "x")
            if f"serial:{hex_val}" in _revoked_certs_memory:
                return True
            if client:
                try:
                    if _certificate_revocation_key_exists(
                        client, f"revoked:cert:serial:{hex_val}", require_redis=require_redis
                    ):
                        return True
                except Exception as exc:
                    log_warning("PKI", f"Ошибка проверки отзыва сертификата в Redis: {exc}")
                    if require_redis or _strict_security_enabled():
                        raise HTTPException(
                            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail="Проверка отзыва сертификата недоступна",
                        ) from exc
        except ValueError:
            pass

    if fingerprint:
        fp_clean = str(fingerprint).strip().lower()
        if f"fp:{fp_clean}" in _revoked_certs_memory:
            return True
        if client:
            try:
                if _certificate_revocation_key_exists(
                    client, f"revoked:cert:fp:{fp_clean}", require_redis=require_redis
                ) or _certificate_revocation_key_exists(
                    client, f"revoked:cert:{fp_clean}", require_redis=require_redis
                ):
                    return True
            except Exception as e:
                log_warning("PKI", f"Ошибка проверки отзыва отпечатка в Redis: {e}")
                if require_redis or _strict_security_enabled():
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Проверка отзыва сертификата недоступна",
                    ) from e

    if agent_id:
        a_clean = str(agent_id).strip().lower()
        if f"agent:{a_clean}" in _revoked_certs_memory:
            return True
        if client:
            try:
                if _certificate_revocation_key_exists(client, f"revoked:agent:{a_clean}", require_redis=require_redis):
                    return True
            except Exception as e:
                log_warning("PKI", f"Ошибка проверки отзыва агента в Redis: {e}")
                if require_redis or _strict_security_enabled():
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Проверка отзыва сертификата недоступна",
                    ) from e

    if not client and (require_redis or _strict_security_enabled()):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Проверка отзыва сертификата недоступна",
        )
    return False


def _reject_revoked_client_certificate(cert_info: dict[str, Any], *, require_crl: bool = False) -> None:
    """Отклоняет сертификат, серийный номер которого есть в подписанном списке отзыва.

    Аргументы:
        cert_info: Метаданные клиентского сертификата, которые передал обратный прокси.

    Вызывает:
        HTTPException: Сертификат отозван либо в строгом режиме список отзыва недоступен.
    """
    from src.common.crl import client_serial_is_revoked

    serial = cert_info.get("serial")
    verified = bool(cert_info.get("verified"))
    if not serial and not verified:
        return
    try:
        if serial and client_serial_is_revoked(str(serial)):
            log_warning("mTLS", f"Отказ в доступе: клиентский сертификат (serial: {serial}) отозван по CRL")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Клиентский сертификат mTLS отозван (Certificate has been revoked)",
            )
    except HTTPException:
        raise
    except FileNotFoundError as exc:
        if (require_crl or _strict_security_enabled()) and verified:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Список отзыва сертификатов недоступен",
            ) from exc
    except ValueError as exc:
        log_warning("mTLS", f"Список отзыва сертификатов недействителен: {exc}")
        if require_crl or _strict_security_enabled():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Список отзыва сертификатов недействителен",
            ) from exc


def _verify_client_certificate_revocation(cert_info: dict[str, Any], *, strict: bool = False) -> None:
    """Проверяет отзыв сертификата в подписанном CRL и в Redis."""
    _reject_revoked_client_certificate(cert_info, require_crl=strict)
    serial = cert_info.get("serial")
    fingerprint = cert_info.get("fingerprint")
    if not serial and not fingerprint:
        return
    revoked = is_certificate_revoked_in_redis(serial, fingerprint, require_redis=strict)
    if not revoked and fingerprint:
        normalized = fingerprint.strip().lower()
        if re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", normalized):
            bare = normalized.removeprefix("sha256:")
            alternate = bare if normalized != bare else f"sha256:{bare}"
            revoked = is_certificate_revoked_in_redis(fingerprint=alternate, require_redis=strict)
    if revoked:
        log_warning("mTLS", f"Отказ в доступе: клиентский сертификат (serial: {serial}) отозван")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Клиентский сертификат mTLS отозван (Certificate has been revoked)",
        )


def rag_client_fingerprint() -> str:
    """Возвращает SHA-256-отпечаток клиентского сертификата чтения корпуса из env или файла."""
    value = os.getenv("RAG_CLIENT_CERT_SHA256", "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{64}", value):
        return value
    pin_file = Path(os.getenv("RAG_CLIENT_CERT_SHA256_FILE", "/certs/rag_runtime.sha256"))
    if pin_file.is_file():
        try:
            raw = pin_file.read_text(encoding="utf-8").strip()
            candidate = raw.split()[0].lower() if raw else ""
            if re.fullmatch(r"[0-9a-f]{64}", candidate):
                return candidate
        except OSError:
            return ""
    return ""


def verify_rag_client_certificate(request: Request) -> dict[str, Any]:
    """Требует проверенный Caddy сертификат, выделенный для чтения корпуса."""
    fingerprint = rag_client_fingerprint()
    if not fingerprint:
        raise HTTPException(status_code=503, detail="Поиск по базе знаний не настроен")
    cert_info = parse_mtls_client_certificate(request)
    presented = (cert_info.get("fingerprint") or "").lower()
    if not cert_info["verified"] or not cert_info.get("serial") or not hmac.compare_digest(presented, fingerprint):
        raise HTTPException(status_code=403, detail="Сертификат клиента поиска не авторизован")
    if not redis_blacklist:
        raise HTTPException(status_code=503, detail="Проверка отзыва сертификата недоступна")
    _verify_client_certificate_revocation(cert_info, strict=True)
    return cert_info


def verify_mtls_client_certificate(request: Request) -> dict[str, Any]:
    """Проверяет отзыв, валидацию и белые списки сертификатов администратора."""
    cert_info = parse_mtls_client_certificate(request)
    _verify_client_certificate_revocation(cert_info)

    if not settings.REQUIRE_MTLS:
        return cert_info

    if not cert_info["verified"]:
        log_warning(
            "mTLS",
            "Отказ в доступе: клиент не предоставил валидный TLS-сертификат "
            f"(статус: {cert_info['raw_verify_status']})",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Требуется действительный клиентский TLS-сертификат (mTLS Mutual Authentication Required)",
        )

    strict_security = os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes")
    if strict_security and not settings.ALLOWED_MTLS_SUBJECTS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="В строгом режиме список ALLOWED_MTLS_SUBJECTS не может быть пустым",
        )

    # Проверка разрешенных субъектов (Common Name или полный Subject)
    if settings.ALLOWED_MTLS_SUBJECTS:
        client_cn = cert_info.get("common_name") or ""
        client_subj = cert_info.get("subject") or ""
        is_subject_allowed = any(
            allowed == client_cn or allowed == client_subj
            for allowed in settings.ALLOWED_MTLS_SUBJECTS
        )
        if not is_subject_allowed:
            log_warning(
                "mTLS",
                f"Отказ в доступе: субъект сертификата '{client_subj}' (CN: '{client_cn}') не входит в белый список",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Клиентский сертификат mTLS не авторизован (субъект: {client_cn or client_subj})",
            )

    # Проверка разрешенных эмитентов (CA)
    if settings.ALLOWED_MTLS_ISSUERS:
        client_issuer = cert_info.get("issuer") or ""
        issuer_cn = extract_cn_from_subject(client_issuer) or ""
        is_issuer_allowed = any(
            allowed == client_issuer or allowed == issuer_cn
            for allowed in settings.ALLOWED_MTLS_ISSUERS
        )
        if not is_issuer_allowed:
            log_warning(
                "mTLS",
                f"Отказ в доступе: эмитент сертификата '{client_issuer}' не входит в белый список доверенных CA",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Эмитент клиентского сертификата mTLS не входит в список доверенных центров авторизации",
            )

    return cert_info


# Алиас функции для точного соответствия спецификации Zero-Trust
verify_mtls_client_identity = verify_mtls_client_certificate


# --- ЗАЩИТА ОТ АТАК ПОВТОРЕНИЯ (NONCE / REPLAY ATTACK PREVENTION) ---

class ReplayStoreUnavailable(RuntimeError):
    """Хранилище повторов не подтвердило уникальность запроса."""


_admin_nonces_memory: dict[str, float] = {}
_admin_nonces_lock = threading.Lock()


def record_admin_nonce_if_new(
    nonce: str, ttl_seconds: int = 300, redis_conn=None, *, require_redis: bool = False
) -> bool:
    """
    Атомарно фиксирует одноразовый Nonce для защиты от атак повторного воспроизведения (Replay Attacks).
    Возвращает True, если Nonce уникален и успешно записан.
    Возвращает False, если Nonce уже использовался (Replay Attack).
    """
    if not nonce or not nonce.strip():
        return False
    nonce = nonce.strip()

    client = redis_conn or redis_blacklist
    if client:
        try:
            key = f"admin:nonce:{nonce}"
            success = client.set(key, "1", ex=ttl_seconds, nx=True)
            if success in (True, 1, "OK", b"OK"):
                return True
            if success in (False, None):
                return False
            if require_redis:
                raise ReplayStoreUnavailable("Некорректный ответ Redis")
        except Exception as e:
            log_warning("ReplayProtection", f"Redis недоступен для проверки nonce ({e})")
            if require_redis or _strict_security_enabled():
                raise ReplayStoreUnavailable("Проверка nonce недоступна") from e

    if require_redis or (client is None and _strict_security_enabled()):
        raise ReplayStoreUnavailable("Проверка nonce недоступна")

    now = time.time()
    with _admin_nonces_lock:
        expired = [k for k, exp in _admin_nonces_memory.items() if exp <= now]
        for k in expired:
            del _admin_nonces_memory[k]
        if nonce in _admin_nonces_memory:
            return False
        _admin_nonces_memory[nonce] = now + ttl_seconds
        return True


def clear_admin_nonces_cache() -> None:
    """Очищает локальный кэш nonces в тестовом режиме.

    Вызывает:
        RuntimeError: Вызов сделан без FINANCIAL_AI_ALLOW_TEST_BRIDGES.
    """
    if os.getenv("FINANCIAL_AI_ALLOW_TEST_BRIDGES", "").lower() not in ("1", "true", "yes"):
        raise RuntimeError("Очистка nonce-кэша запрещена без FINANCIAL_AI_ALLOW_TEST_BRIDGES")
    with _admin_nonces_lock:
        _admin_nonces_memory.clear()


def discard_admin_nonce(nonce: str, redis_conn=None) -> None:
    """Сбрасывает зарезервированный Nonce при сбое валидации подписи (защита от DoS по сожжению Nonce)."""
    if not nonce or not nonce.strip():
        return
    nonce = nonce.strip()
    client = redis_conn or redis_blacklist
    if client:
        try:
            client.delete(f"admin:nonce:{nonce}")
        except Exception:
            pass
    with _admin_nonces_lock:
        _admin_nonces_memory.pop(nonce, None)


# --- ЦИФРОВЫЕ ПОДПИСИ И ВЕРИФИКАЦИЯ (DIGITAL SIGNATURES & X.509) ---


def compute_rag_canonical_digest(timestamp: int | str, nonce: str, body_bytes: bytes) -> bytes:
    """
    Вычисляет канонические байты для цифровой подписи документа:
    Canonical_String = Timestamp + "\\n" + Nonce + "\\n" + SHA256(Body)
    """
    body_digest = hashlib.sha256(body_bytes).hexdigest()
    canonical_str = f"{timestamp}\n{nonce}\n{body_digest}"
    return canonical_str.encode("utf-8")


def verify_digital_signature(public_key_or_cert: str | bytes, signature_b64: str, data_bytes: bytes) -> bool:
    """
    Проверяет цифровую подпись данных с поддержкой X.509 сертификатов, открытых ключей RSA и ECDSA.
    Поддерживает алгоритмы RSA-PSS, RSA-PKCS1v15 (Windows Hello / TPM CNG) и ECDSA (NIST P-256).
    """
    try:
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

        raw_sig = base64.b64decode(signature_b64.strip())

        pub_key = None
        if isinstance(public_key_or_cert, x509.Certificate):
            pub_key = public_key_or_cert.public_key()
        elif (
            isinstance(public_key_or_cert, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey))
            or hasattr(public_key_or_cert, "verify")
            and not isinstance(public_key_or_cert, (str, bytes, bytearray))
        ):
            pub_key = public_key_or_cert
        else:
            if isinstance(public_key_or_cert, str):
                pem_bytes = public_key_or_cert.strip().encode("utf-8")
            else:
                pem_bytes = bytes(public_key_or_cert).strip()

            if b"-----BEGIN CERTIFICATE-----" in pem_bytes:
                cert = x509.load_pem_x509_certificate(pem_bytes)
                pub_key = cert.public_key()
            elif b"-----BEGIN PUBLIC KEY-----" in pem_bytes or b"-----BEGIN RSA PUBLIC KEY-----" in pem_bytes:
                pub_key = serialization.load_pem_public_key(pem_bytes)
            else:
                try:
                    der_bytes = base64.b64decode(pem_bytes)
                    cert = x509.load_der_x509_certificate(der_bytes)
                    pub_key = cert.public_key()
                except Exception:
                    try:
                        pub_key = serialization.load_der_public_key(der_bytes)
                    except Exception:
                        pass

        if pub_key is None:
            log_warning("Криптография", "Не удалось извлечь открытый ключ для проверки подписи")
            return False

        if isinstance(pub_key, rsa.RSAPublicKey):
            # 1. RSA-PSS (Max Salt Length)
            try:
                pub_key.verify(
                    raw_sig,
                    data_bytes,
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH,
                    ),
                    hashes.SHA256(),
                )
                return True
            except InvalidSignature:
                pass
            except Exception:
                pass

            # 2. RSA-PSS (Digest Salt Length)
            try:
                pub_key.verify(
                    raw_sig,
                    data_bytes,
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.DIGEST_LENGTH,
                    ),
                    hashes.SHA256(),
                )
                return True
            except InvalidSignature:
                pass
            except Exception:
                pass

            # 3. RSA PKCS#1 v1.5 (совместимость с аппаратными токенами / TPM)
            try:
                pub_key.verify(raw_sig, data_bytes, padding.PKCS1v15(), hashes.SHA256())
                return True
            except InvalidSignature:
                pass
            except Exception:
                pass

        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            try:
                pub_key.verify(raw_sig, data_bytes, ec.ECDSA(hashes.SHA256()))
                return True
            except InvalidSignature:
                pass
            except Exception:
                pass

        return False
    except Exception as e:
        log_warning("Криптография", f"Ошибка валидации цифровой подписи: {e}")
        return False


def sign_server_receipt(receipt_data: dict, private_key_pem: str | None = None) -> tuple[str, str]:
    """
    Подписывает квитанцию о приеме документа (AckReceipt) приватным ключом сервера (RSA-PSS / SHA-256).
    Возвращает кортеж (signature_b64, key_fingerprint).
    """
    try:
        import json

        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

        key_pem = private_key_pem or settings.PRIVATE_KEY
        priv_key = serialization.load_pem_private_key(key_pem.encode("utf-8"), password=None)
        excluded = {
            "signature",
            "server_key_fingerprint",
            "server_cert",
            "receipt_verified",
        }
        clean_receipt = {k: v for k, v in receipt_data.items() if k not in excluded}
        canonical_receipt = json.dumps(clean_receipt, sort_keys=True, ensure_ascii=False).encode("utf-8")
        if isinstance(priv_key, rsa.RSAPrivateKey):
            raw_sig = priv_key.sign(
                canonical_receipt,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
        elif isinstance(priv_key, ec.EllipticCurvePrivateKey):
            raw_sig = priv_key.sign(canonical_receipt, ec.ECDSA(hashes.SHA256()))
        else:
            raise TypeError(f"Неподдерживаемый тип ключа для подписи квитанции: {type(priv_key).__name__}")

        sig_b64 = base64.b64encode(raw_sig).decode("ascii")
        pub_pem = (
            priv_key.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("utf-8")
        )
        fp = calculate_key_fingerprint(pub_pem)
        return sig_b64, fp
    except Exception as e:
        log_error("Криптография", f"Сбой подписания квитанции сервера: {e}")
        return "", "sha256:unknown"


# --- СЕРВЕРНАЯ ВАЛИДАЦИЯ ЦЕПОЧКИ ДОВЕРИЯ X.509 И СТАТУСА ОТЗЫВА (ZERO-TRUST PKI) ---

_trusted_root_ca_cache: Any | None = None


def _test_trust_override_allowed() -> bool:
    """Сообщает, разрешена ли явная тестовая подмена доверия."""
    return os.getenv("FINANCIAL_AI_ALLOW_TEST_BRIDGES", "").lower() in ("1", "true", "yes")


def set_trusted_root_ca(ca_input: Any) -> None:
    """Устанавливает доверенный Root CA только при явном тестовом флаге.

    Вызывает:
        RuntimeError: Вызов сделан без FINANCIAL_AI_ALLOW_TEST_BRIDGES.
    """
    if not _test_trust_override_allowed():
        raise RuntimeError("Подмена доверенного CA запрещена без FINANCIAL_AI_ALLOW_TEST_BRIDGES")
    global _trusted_root_ca_cache
    _trusted_root_ca_cache = parse_x509_certificate(ca_input)
    import sys

    for mod_name in ["security", "src.admin_server.fastapi.security", "fastapi.security"]:
        if mod_name in sys.modules and sys.modules[mod_name] is not sys.modules.get(__name__):
            target = sys.modules[mod_name]
            if hasattr(target, "_trusted_root_ca_cache"):
                setattr(target, "_trusted_root_ca_cache", _trusted_root_ca_cache)


def reset_trusted_root_ca() -> None:
    """Сбрасывает закешированный Root CA только в тестовом режиме.

    Вызывает:
        RuntimeError: Вызов сделан без FINANCIAL_AI_ALLOW_TEST_BRIDGES.
    """
    if not _test_trust_override_allowed():
        raise RuntimeError("Сброс доверенного CA запрещён без FINANCIAL_AI_ALLOW_TEST_BRIDGES")
    global _trusted_root_ca_cache
    _trusted_root_ca_cache = None
    import sys

    for mod_name in ["security", "src.admin_server.fastapi.security", "fastapi.security"]:
        if mod_name in sys.modules and sys.modules[mod_name] is not sys.modules.get(__name__):
            target = sys.modules[mod_name]
            if hasattr(target, "_trusted_root_ca_cache"):
                setattr(target, "_trusted_root_ca_cache", None)


def parse_x509_certificate(cert_input: Any) -> Any | None:
    """
    Универсально парсит X.509 сертификат из объекта Certificate, пути Path/str, PEM-строки или байт (DER/PEM).
    """
    if not cert_input:
        return None

    from cryptography import x509

    if isinstance(cert_input, x509.Certificate):
        return cert_input

    try:
        from pathlib import Path

        # 1. Если передан Path или строка пути к файлу
        if isinstance(cert_input, (str, Path)):
            cert_str = str(cert_input).strip()
            if "%" in cert_str:
                import urllib.parse

                try:
                    unquoted = urllib.parse.unquote(cert_str)
                    if "BEGIN CERTIFICATE" in unquoted:
                        cert_str = unquoted
                except Exception:
                    pass
            if len(cert_str) < 1024 and "\n" not in cert_str:
                p = Path(cert_str)
                if p.exists() and p.is_file():
                    content = p.read_bytes().strip()
                    if b"BEGIN CERTIFICATE" in content:
                        return x509.load_pem_x509_certificate(content)
                    else:
                        return x509.load_der_x509_certificate(content)

            # 2. Если это PEM-строка с заголовком
            if "BEGIN CERTIFICATE" in cert_str:
                return x509.load_pem_x509_certificate(cert_str.encode("utf-8"))

            # 3. Если это Base64-закодированный PEM или DER
            try:
                raw = base64.b64decode(cert_str)
                if b"BEGIN CERTIFICATE" in raw:
                    return x509.load_pem_x509_certificate(raw)
                return x509.load_der_x509_certificate(raw)
            except Exception:
                pass

        # 4. Если переданы байты
        if isinstance(cert_input, (bytes, bytearray)):
            b = bytes(cert_input).strip()
            if b"BEGIN CERTIFICATE" in b:
                return x509.load_pem_x509_certificate(b)
            return x509.load_der_x509_certificate(b)
    except Exception as e:
        log_warning("X509Parser", f"Ошибка парсинга X.509 сертификата: {e}")
        return None

    return None


def get_trusted_root_ca(custom_ca: Any | None = None) -> Any | None:
    """
    Разрешает доверенный корневой сертификат Root CA:
    1. Переданный аргумент custom_ca;
    2. Установленный в памяти Root CA (_trusted_root_ca_cache);
    3. Переменные окружения ROOT_CA_CERT_PATH, SSL_CERT_FILE, CA_CERT_PATH, REDIS_SSL_CA_CERTS;
    4. Стандартные пути файловой системы (/certs/ca.crt, /etc/caddy/certs/ca.crt, certs/ca.crt, и др.).
    """
    global _trusted_root_ca_cache

    if custom_ca is not None:
        parsed = parse_x509_certificate(custom_ca)
        if parsed:
            return parsed

    if _trusted_root_ca_cache is not None:
        return _trusted_root_ca_cache

    env_vars = [
        "ROOT_CA_CERT_PATH",
        "SSL_CERT_FILE",
        "CA_CERT_PATH",
        "REDIS_SSL_CA_CERTS",
    ]
    for var in env_vars:
        val = os.getenv(var, "").strip()
        if val and os.path.exists(val):
            parsed = parse_x509_certificate(val)
            if parsed:
                _trusted_root_ca_cache = parsed
                return parsed

    default_paths = [
        "/certs/ca.crt",
        "/etc/caddy/certs/ca.crt",
        "./certs/ca.crt",
        "certs/ca.crt",
    ]
    try:
        repo_ca = Path(__file__).resolve().parents[3] / "certs" / "ca.crt"
        default_paths.append(str(repo_ca))
    except Exception:
        pass

    for p in default_paths:
        if p and os.path.exists(p):
            parsed = parse_x509_certificate(p)
            if parsed:
                _trusted_root_ca_cache = parsed
                return parsed

    return None


def verify_certificate_signature(cert: Any, issuer_public_key: Any) -> None:
    """
    Верифицирует цифровую подпись сертификата открытым ключом издателя (Root CA / Intermediate CA).
    Возбуждает исключение (InvalidSignature / ValueError / TypeError), если подпись неверна.
    """
    from cryptography.hazmat.primitives.asymmetric import ec, padding

    if isinstance(issuer_public_key, rsa.RSAPublicKey):
        issuer_public_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    elif isinstance(issuer_public_key, ec.EllipticCurvePublicKey):
        issuer_public_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            ec.ECDSA(cert.signature_hash_algorithm),
        )
    elif hasattr(issuer_public_key, "verify"):
        issuer_public_key.verify(cert.signature, cert.tbs_certificate_bytes, cert.signature_hash_algorithm)
    else:
        raise TypeError(f"Неподдерживаемый тип открытого ключа издателя: {type(issuer_public_key)}")


def validate_x509_certificate_chain(
    cert_input: Any,
    enclave_cert_input: Any | None = None,
    root_ca_input: Any | None = None,
    redis_conn=None,
    at_time: datetime | None = None,
) -> tuple[Any, Any]:
    """
    Серверная Zero-Trust валидация клиентского сертификата X.509:
    1. Парсинг сертификата leaf_cert и промежуточного enclave_cert;
    2. Проверка срока действия (NotBefore <= now <= NotAfter);
    3. Строгий запрет самоподписанных сертификатов (Subject == Issuer);
    4. Разрешение доверенного Root CA (при отсутствии -> 500 Internal Server Error);
    5. Проверка цепочки доверия (Root CA -> Leaf или Root CA -> Enclave -> Leaf);
    6. Проверка статуса отзыва в Redis (CRL: serial dec/hex, fingerprint, subject CN);
    7. Возврат кортежа (leaf_cert, pub_key).

    При нарушении правил безопасности вызывает HTTPException(401).
    """

    # 1. Парсинг целевого сертификата
    leaf_cert = parse_x509_certificate(cert_input)
    if not leaf_cert:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Некорректный формат клиентского сертификата X.509 (ожидается PEM/Base64)",
        )

    # 2. Проверка срока действия
    check_time = at_time or datetime.now(UTC)
    if check_time < leaf_cert.not_valid_before_utc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=(
                "Срок действия клиентского сертификата еще не наступил "
                f"(действителен с: {leaf_cert.not_valid_before_utc})"
            ),
        )
    if check_time > leaf_cert.not_valid_after_utc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=(f"Срок действия клиентского сертификата истек (действителен до: {leaf_cert.not_valid_after_utc})"),
        )

    # 3. Строгий запрет самоподписанных сертификатов
    if leaf_cert.issuer == leaf_cert.subject:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=(
                f"Клиентский сертификат является самоподписанным "
                f"(Subject == Issuer: '{leaf_cert.subject.rfc4514_string()}'). "
                "В боевой Zero-Trust архитектуре самоподписанные сертификаты строго запрещены: "
                "сертификат обязан быть подписан доверенным Root CA."
            ),
        )

    # 4. Разрешение Root CA
    root_ca = get_trusted_root_ca(root_ca_input)
    if not root_ca:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Корневой удостоверяющий центр (Root CA / ca.crt) не настроен на сервере",
        )

    # 5. Проверка цепочки доверия
    if enclave_cert_input:
        enclave_cert = parse_x509_certificate(enclave_cert_input)
        if not enclave_cert:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Некорректный формат промежуточного сертификата Анклава (X-Enclave-Cert)",
            )
        # Проверка срока действия анклава
        if check_time < enclave_cert.not_valid_before_utc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Срок действия промежуточного сертификата Анклава еще не наступил",
            )
        if check_time > enclave_cert.not_valid_after_utc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Срок действия промежуточного сертификата Анклава истек",
            )
        # Проверка, что Анклав подписан Root CA
        if enclave_cert.issuer != root_ca.subject:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    f"Эмитент сертификата Анклава ({enclave_cert.issuer.rfc4514_string()}) "
                    f"не совпадает с Root CA ({root_ca.subject.rfc4514_string()})"
                ),
            )

        # Валидация X.509 расширений Root CA (RFC 5280)
        try:
            root_bc_ext = root_ca.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS)
            if not root_bc_ext.value.ca:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Корневой сертификат Root CA обязан иметь расширение BasicConstraints с флагом CA=True",
                )
            if root_bc_ext.value.path_length is not None and root_bc_ext.value.path_length < 1:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=(
                        "Корневой сертификат Root CA исчерпал лимит вложенности "
                        "центров сертификации (path_length < 1)"
                    ),
                )
        except x509.ExtensionNotFound:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Корневой сертификат Root CA не содержит обязательного расширения BasicConstraints",
            )

        # Валидация X.509 расширений промежуточного CA Анклава (RFC 5280)
        try:
            bc_ext = enclave_cert.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS)
            if not bc_ext.value.ca:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Промежуточный сертификат Анклава обязан иметь расширение BasicConstraints с флагом CA=True",
                )
        except x509.ExtensionNotFound:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Промежуточный сертификат Анклава не содержит обязательного расширения BasicConstraints",
            )

        try:
            ku_ext = enclave_cert.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE)
            if not ku_ext.value.key_cert_sign:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=(
                        "Сертификат Анклава не обладает полномочиями подписи "
                        "сертификатов (KeyUsage: key_cert_sign=False)"
                    ),
                )
        except x509.ExtensionNotFound:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    "Промежуточный сертификат Анклава обязан содержать "
                    "расширение KeyUsage с флагом key_cert_sign=True"
                ),
            )

        try:
            verify_certificate_signature(enclave_cert, root_ca.public_key())
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Сертификат Анклава не прошел верификацию подписи доверенным Root CA: {e}",
            )
        # Проверка, что leaf_cert подписан Анклавом
        if leaf_cert.issuer != enclave_cert.subject:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    f"Эмитент сертификата клиента ({leaf_cert.issuer.rfc4514_string()}) "
                    f"не совпадает с сертификатом Анклава ({enclave_cert.subject.rfc4514_string()})"
                ),
            )
        try:
            verify_certificate_signature(leaf_cert, enclave_cert.public_key())
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Клиентский сертификат не прошел верификацию подписи промежуточным Анклавом: {e}",
            )
        # Проверка отзыва сертификата Анклава в Redis
        enc_serial_dec = str(enclave_cert.serial_number)
        enc_serial_hex = format(enclave_cert.serial_number, "x")
        enc_fp = f"sha256:{hashlib.sha256(enclave_cert.public_bytes(serialization.Encoding.DER)).hexdigest()}"
        enc_cn = extract_cn_from_subject(enclave_cert.subject.rfc4514_string())
        if (
            is_certificate_revoked_in_redis(serial=enc_serial_dec, redis_conn=redis_conn)
            or is_certificate_revoked_in_redis(serial=enc_serial_hex, redis_conn=redis_conn)
            or is_certificate_revoked_in_redis(fingerprint=enc_fp, redis_conn=redis_conn)
            or (enc_cn and is_certificate_revoked_in_redis(agent_id=enc_cn, redis_conn=redis_conn))
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Промежуточный сертификат Анклава отозван в Redis CRL (Parent CA has been revoked)",
            )
    else:
        # Прямая 2-уровневая цепочка: Root CA -> Leaf Cert
        if leaf_cert.issuer != root_ca.subject:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    f"Эмитент сертификата ({leaf_cert.issuer.rfc4514_string()}) "
                    f"не совпадает с доверенным Root CA ({root_ca.subject.rfc4514_string()})"
                ),
            )
        try:
            verify_certificate_signature(leaf_cert, root_ca.public_key())
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Клиентский сертификат не прошел верификацию подписи доверенным Root CA: {e}",
            )

    # 5.1 Валидация X.509 расширений конечного сертификата клиента (leaf_cert)
    try:
        leaf_bc = leaf_cert.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS)
        if leaf_bc.value.ca:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    "Клиентский сертификат конечного узла (leaf) не может "
                    "являться центром сертификации (CA=True запрещен)"
                ),
            )
    except x509.ExtensionNotFound:
        pass

    try:
        leaf_ku = leaf_cert.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE)
        if leaf_ku.value.key_cert_sign:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    "Клиентский сертификат не может обладать полномочиями подписи "
                    "сертификатов (key_cert_sign=True запрещен)"
                ),
            )
        if not leaf_ku.value.digital_signature:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    "Клиентский сертификат должен иметь право создания цифровой "
                    "подписи (KeyUsage: digital_signature=True)"
                ),
            )
    except x509.ExtensionNotFound:
        pass

    # 6. Проверка отзыва клиентского сертификата в Redis
    serial_dec = str(leaf_cert.serial_number)
    serial_hex = format(leaf_cert.serial_number, "x")
    der_bytes = leaf_cert.public_bytes(serialization.Encoding.DER)
    fp = f"sha256:{hashlib.sha256(der_bytes).hexdigest()}"
    cn = extract_cn_from_subject(leaf_cert.subject.rfc4514_string())

    if (
        is_certificate_revoked_in_redis(serial=serial_dec, redis_conn=redis_conn)
        or is_certificate_revoked_in_redis(serial=serial_hex, redis_conn=redis_conn)
        or is_certificate_revoked_in_redis(fingerprint=fp, redis_conn=redis_conn)
        or (cn and is_certificate_revoked_in_redis(agent_id=cn, redis_conn=redis_conn))
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Клиентский сертификат или идентичность отозваны в Redis CRL (Certificate has been revoked)",
        )

    # 7. Извлечение открытого ключа
    pub_key = leaf_cert.public_key()
    return leaf_cert, pub_key
