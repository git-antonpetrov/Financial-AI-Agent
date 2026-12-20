"""Хранит конфигурацию безопасности административного API и клиент Redis чёрного списка."""

import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi.security import OAuth2PasswordBearer

try:
    import redis  # type: ignore
except ImportError:
    redis = None

from src.admin.servers.shared.security._state import _strict_security_enabled
from src.admin.servers.shared.security.encryption import resolve_encryption_key
from src.admin.servers.shared.security.signatures import calculate_key_fingerprint
from src.common.logging import log_error, log_info
from src.common.security.production_secrets import reject_known_placeholder_secrets

VALID_ADMIN_USERS: set[str] = {"admin", "operator", "auditor"}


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
            repo_certs = Path(__file__).resolve().parents[5] / "certs"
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
            repo_certs = Path(__file__).resolve().parents[5] / "certs"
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


settings = Settings()

# Настройка Redis для JWT Blacklist
REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD", "")
REDIS_SSL_CA = os.getenv("REDIS_SSL_CA_CERTS", "/certs/ca.crt")

try:
    if redis is not None:
        from src.common.storage.redis_factory import redis_connection_kwargs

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

__all__ = [
    "REDIS_HOST",
    "REDIS_PASSWORD",
    "REDIS_PORT",
    "REDIS_SSL_CA",
    "Settings",
    "VALID_ADMIN_USERS",
    "_strict_security_enabled",
    "calculate_key_fingerprint",
    "oauth2_scheme",
    "redis_blacklist",
    "settings",
]
