#!/usr/bin/env python3
"""
Скрипт первоначальной инициализации обязательных переменных окружения безопасности на сервере (VPS):
- Генерация 2048-битной RSA-пары для асимметричной подписи JWT (RS256);
- Генерация 256-битного мастер-ключа шифрования Data at Rest (DATA_ENCRYPTION_KEY);
- Генерация секрета 2FA TOTP (ADMIN_TOTP_SECRET);
- Генерация криптостойких паролей для БД, Redis, MinIO и ChromaDB (при отсутствии или небезопасных значениях);
- Настройка параметров сквозного Zero-Trust шифрования (POSTGRES_SSLMODE=require, REDIS_SSL=true, MINIO_SECURE=true);
- Настройка параметров Caddy и mTLS.

Не изменяет исходники app-server и security.py: список субъектов mTLS
записывает только в файл окружения.
"""

import base64
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.common.security.domain_validation import (  # noqa: E402
    DEFAULT_ADMIN_DOMAIN,
    DEFAULT_ADMIN_LOCAL_DOMAIN,
    MAX_CN_LENGTH,
    MAX_DNS_LENGTH,
    parse_cors_allowed_origins_env,
    resolve_admin_domain,
)

_REPEATED_HEX_BLOCK = "0123456789abcdef"
_WEAK_TOTP_BLOCK = "JBSWY3DPEHPK3PXP"
_SUPERADMIN_CLIENT_CN = "superadmin-workstation"
_KNOWN_KMS_PLACEHOLDER = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_BCRYPT_HASH_KEYS = frozenset({"ADMIN_PASSWORD_HASH", "OPERATOR_PASSWORD_HASH", "AUDITOR_PASSWORD_HASH"})
_BCRYPT_HASH_RE = re.compile(r"\$2[abxy]?\$[0-9]{2}\$[./A-Za-z0-9]{53}")
_AGENT_RUNTIME_DEFAULTS: dict[str, str] = {
    "AGENT_RUNTIME_CLIENT_ID": "",
    "AGENT_RUNTIME_RAG_URL": "https://admin-server.internal",
    "AGENT_RUNTIME_RAG_CA": "/app/certs/ca.crt",
    "AGENT_RUNTIME_RAG_CLIENT_CERT": "/app/certs/rag_runtime.crt",
    "AGENT_RUNTIME_RAG_CLIENT_KEY": "/app/certs/rag_runtime.key",
    "AGENT_RUNTIME_RAG_SERVER_CERT": "/app/certs/admin_server.crt",
    "AGENT_RUNTIME_PRIVACY_KEY_FILE": "/app/jobs-key/privacy.key",
}
_DEPRECATED_ENV_KEYS: frozenset[str] = frozenset({
    "PROXY_INTERNAL_SECRET",
    "AGENT_BANK_BOOTSTRAP_TOKEN",
    "AGENT_DIGITAL_BOOTSTRAP_TOKEN",
    "AGENT_INVEST_BOOTSTRAP_TOKEN",
    "AGENT_MAIN_BOOTSTRAP_TOKEN",
    "AGENT_ORACLE_BOOTSTRAP_TOKEN",
    "ORACLE_BOOTSTRAP_TOKEN",
    "BANK_DB_PASSWORD",
    "DIGITAL_DB_PASSWORD",
    "INVEST_DB_PASSWORD",
    "CONTENTAI_USERNAME",
    "CONTENTAI_PASSWORD",
    "CONTENT_AI_API_URI",
    "CHUNK_SIZE",
    "CHUNK_OVERLAP",
    "REQUIRE_ENCLAVE_SIGNATURE",
    "REQUIRE_ORACLE_SIGNATURE",
    "VERTEX_BASE_URL",
    "TAVILY_BASE_URL",
    "GATEWAY_SECRET",
    "AGENT_RUNTIME_BANK_CA",
    "AGENT_RUNTIME_BANK_CLIENT_CERT",
    "AGENT_RUNTIME_BANK_CLIENT_KEY",
    "AGENT_RUNTIME_BANK_SERVER_CERT",
    "AGENT_RUNTIME_BANK_URL",
    "AGENT_RUNTIME_DIGITAL_CA",
    "AGENT_RUNTIME_DIGITAL_CLIENT_CERT",
    "AGENT_RUNTIME_DIGITAL_CLIENT_KEY",
    "AGENT_RUNTIME_DIGITAL_SERVER_CERT",
    "AGENT_RUNTIME_DIGITAL_URL",
    "AGENT_RUNTIME_INVEST_CA",
    "AGENT_RUNTIME_INVEST_CLIENT_CERT",
    "AGENT_RUNTIME_INVEST_CLIENT_KEY",
    "AGENT_RUNTIME_INVEST_SERVER_CERT",
    "AGENT_RUNTIME_INVEST_URL",
})

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def generate_rsa_keypair(priv_path: str | None = None, pub_path: str | None = None) -> tuple[str, str]:
    """
    Генерирует пару RSA-2048 в оперативной памяти через библиотеку cryptography.
    Опционально сохраняет в файлы, если пути переданы явно (для совместимости).
    """
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        priv_bytes = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        if priv_path and pub_path:
            os.makedirs(os.path.dirname(os.path.abspath(priv_path)), exist_ok=True)
            os.makedirs(os.path.dirname(os.path.abspath(pub_path)), exist_ok=True)
            with open(priv_path, "wb") as f:
                f.write(priv_bytes)
            with open(pub_path, "wb") as f:
                f.write(pub_bytes)
            try:
                os.chmod(priv_path, 0o600)
                os.chmod(pub_path, 0o644)
            except Exception:
                pass

        priv_pem = priv_bytes.decode("utf-8").strip().replace("\n", "\\n")
        pub_pem = pub_bytes.decode("utf-8").strip().replace("\n", "\\n")
        return priv_pem, pub_pem
    except Exception:
        if priv_path and pub_path:
            os.makedirs(os.path.dirname(os.path.abspath(priv_path)), exist_ok=True)
            os.makedirs(os.path.dirname(os.path.abspath(pub_path)), exist_ok=True)
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", priv_path],
                check=True,
            )
            subprocess.run(
                ["openssl", "rsa", "-in", priv_path, "-pubout", "-out", pub_path],
                check=True,
            )
            with open(priv_path, "r", encoding="utf-8") as f:
                priv_pem = f.read().strip().replace("\n", "\\n")
            with open(pub_path, "r", encoding="utf-8") as f:
                pub_pem = f.read().strip().replace("\n", "\\n")
            return priv_pem, pub_pem
        raise RuntimeError("Ошибка генерации RSA ключей подписи JWT в памяти.")


def is_repeated_token(value: str, block: str) -> bool:
    """Сообщает, что значение пустое или состоит только из повторов известного блока.

    Аргументы:
        value: Текущее значение переменной окружения.
        block: Известный слабый фрагмент из шаблона.

    Возвращает:
        True, если значение нужно заменить. Случайная строка той же длины остаётся.
    """
    if not value:
        return True
    if not block or len(value) % len(block) != 0:
        return False
    return value == block * (len(value) // len(block))


def is_known_weak_kms(value: str) -> bool:
    """Сообщает, что ключ MinIO KMS пустой или совпадает с известным плейсхолдером.

    Длина хвоста 44 или 64 сама по себе не считается слабостью: столько же
    символов у нормального Base64 и hex.

    Аргументы:
        value: Текущее значение MINIO_KMS_SECRET_KEY.

    Возвращает:
        True, если ключ нужно сгенерировать заново.
    """
    raw = value.strip().strip('"').strip("'")
    if not raw or _KNOWN_KMS_PLACEHOLDER in raw:
        return True
    tail = raw.split(":")[-1]
    return is_repeated_token(tail, _REPEATED_HEX_BLOCK)


def common_name_from_certificate(path: Path) -> str:
    """Читает CN из PEM-сертификата.

    Аргументы:
        path: Путь к файлу сертификата.

    Возвращает:
        CN либо пустую строку, если файл отсутствует или не читается.
    """
    if not path.is_file():
        return ""
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        certificate = x509.load_pem_x509_certificate(path.read_bytes())
        attributes = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    except Exception:
        return ""
    if not attributes:
        return ""
    return str(attributes[0].value).replace("\n", "").replace("\r", "").strip()


def issued_superadmin_common_name(project_dir: str) -> str:
    """Возвращает CN выпущенного клиента superadmin-workstation.

    Аргументы:
        project_dir: Корень проекта, где может лежать уже выпущенный сертификат.

    Возвращает:
        CN из admin_client.crt, если файл читается. Иначе CN, который
        bootstrap PKI назначает рабочей станции супер-администратора.
    """
    root = Path(project_dir)
    candidates = (
        root / "certs" / "admin_client.crt",
        root / "certs" / "admin_client_certs" / "admin_client.crt",
        root / "certs" / "client.crt",
    )
    for path in candidates:
        common_name = common_name_from_certificate(path)
        if common_name:
            return common_name
    return _SUPERADMIN_CLIENT_CN


def resolve_rag_client_cert_sha256(project_dir: str) -> str:
    """Извлекает SHA-256 отпечаток сертификата чтения RAG из доступных локальных артефактов PKI.

    Аргументы:
        project_dir: Корень проекта, где могут находиться экспортированные сертификаты.

    Возвращает:
        Строку из 64 строчных hex-символов или пустую строку, если материалы ещё не выпущены.
    """
    root = Path(project_dir)
    sha_candidates = (
        root / "certs" / "ca_public" / "rag_runtime.sha256",
        root / "certs" / "admin_certs" / "rag_runtime.sha256",
        root / "certs" / "rag_runtime.sha256",
    )
    for sha_path in sha_candidates:
        if sha_path.is_file():
            candidate = sha_path.read_text(encoding="utf-8").strip().lower()
            if _SHA256_HEX_RE.fullmatch(candidate):
                return candidate

    cert_candidates = (
        root / "certs" / "agent_runtime_certs" / "rag_runtime.crt",
        root / "certs" / "rag_runtime.crt",
    )
    for cert_path in cert_candidates:
        if cert_path.is_file():
            try:
                from cryptography import x509
                from cryptography.hazmat.primitives import hashes

                certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())
                return certificate.fingerprint(hashes.SHA256()).hex().lower()
            except Exception:
                continue
    return ""


def _format_env_assignment(key: str, value: str) -> str:
    """Записывает bcrypt как литерал, чтобы Compose не подставлял переменные из хеша."""
    if key in _BCRYPT_HASH_KEYS:
        hash_value = value.replace("$$", "$")
        if _BCRYPT_HASH_RE.fullmatch(hash_value):
            value = f"'{hash_value}'"
    return f"{key}={value}\n"


def upsert_env_value(env_path: Path, key: str, value: str) -> None:
    """Обновляет или добавляет одну переменную в файле окружения без печати секретов.

    Аргументы:
        env_path: Путь к файлу ``.env``.
        key: Имя обновляемой переменной.
        value: Новое значение переменной.

    Побочные эффекты:
        Создаёт или перезаписывает ``env_path`` и устанавливает режим ``0o600``.
    """
    lines = env_path.read_text(encoding="utf-8").splitlines(keepends=True) if env_path.is_file() else []
    updated: list[str] = []
    replaced = False
    assignment = _format_env_assignment(key, value)
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            current_key, _ = stripped.split("=", 1)
            if current_key.strip() == key:
                updated.append(assignment)
                replaced = True
                continue
        updated.append(line)
    if not replaced:
        if updated and not updated[-1].endswith("\n"):
            updated[-1] = updated[-1] + "\n"
        updated.append(assignment)
    env_path.write_text("".join(updated), encoding="utf-8")
    try:
        os.chmod(env_path, 0o600)
    except OSError:
        pass


def store_initial_admin_password(project_dir: str, password: str, explicit_path: str | None) -> str:
    """Записывает первичный пароль администратора в файл и не возвращает его в журнал.

    Аргументы:
        project_dir: Корень проекта, если явный путь не задан.
        password: Пароль, который только что сгенерирован.
        explicit_path: Куда записать пароль. Пустое значение означает `.secrets` в проекте.

    Возвращает:
        Путь к файлу с паролем.

    Побочные эффекты:
        Создаёт каталог с режимом 0700 и файл с режимом 0600, если ОС позволяет.
    """
    if explicit_path:
        path = Path(explicit_path)
    else:
        path = Path(project_dir) / ".secrets" / "initial_admin_password"
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    path.write_text(password + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return str(path)


def setup_vps(
    project_dir: str | None = None,
    initial_password_file: str | None = None,
    rag_client_cert_sha256: str | None = None,
) -> dict[str, str]:
    """Заполняет .env криптостойкими секретами и настройками рантайма без правки кода сервисов.

    Заменяет известные плейсхолдеры из шаблона и оставляет уже случайные значения.
    Пустые ADMIN_DOMAIN и ADMIN_LOCAL_DOMAIN заполняются значениями по умолчанию,
    а пустой ALLOWED_MTLS_SUBJECTS получает CN клиента superadmin-workstation.
    Заполняет отсутствующие настройки AGENT_RUNTIME_* безопасными умолчаниями и,
    при наличии отпечатка rag_runtime, обновляет RAG_CLIENT_CERT_SHA256. Пароль
    администратора пишет в файл и не печатает.

    Аргументы:
        project_dir: Корень проекта. Пустое значение означает каталог над scripts.
        initial_password_file: Файл первичного пароля. Пустое значение означает
            `.secrets/initial_admin_password` внутри проекта.
        rag_client_cert_sha256: Необязательный SHA-256 отпечаток сертификата чтения RAG.

    Возвращает:
        Словарь с описанием значений, которые функция сгенерировала в этот запуск.
        Сам пароль в словарь не входит.

    Побочные эффекты:
        Создаёт или перезаписывает .env и выставляет права 0600, если ОС позволяет.
        При смене пароля администратора создаёт файл с этим паролем.
    """
    if project_dir is None:
        project_dir = str(Path(__file__).resolve().parents[2])
    else:
        project_dir = os.path.abspath(project_dir)

    env_path = os.path.join(project_dir, ".env")
    example_path = os.path.join(project_dir, ".env.example")
    data_dir = os.path.join(project_dir, "data")
    os.makedirs(data_dir, exist_ok=True)

    env_lines: list[str] = []
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            env_lines = f.readlines()
    elif os.path.exists(example_path):
        with open(example_path, "r", encoding="utf-8") as f:
            env_lines = f.readlines()

    # Разбирает существующие ключи
    env_dict: dict[str, str] = {}
    for line in env_lines:
        line_s = line.strip()
        if line_s and not line_s.startswith("#") and "=" in line_s:
            k, v = line_s.split("=", 1)
            env_dict[k.strip()] = v.strip().strip('"').strip("'")

    # Подтягивает отсутствующие ключи из .env.example с их значениями по умолчанию
    if os.path.exists(example_path):
        with open(example_path, "r", encoding="utf-8") as f:
            for line in f:
                line_s = line.strip()
                if line_s and not line_s.startswith("#") and "=" in line_s:
                    k, v = line_s.split("=", 1)
                    key_name = k.strip()
                    if key_name not in env_dict:
                        env_dict[key_name] = v.strip().strip('"').strip("'")

    # Удаляет устаревшие переменные прежней архитектуры (включая прежние URL прокси-узлов)
    removed_deprecated = [key for key in sorted(_DEPRECATED_ENV_KEYS) if env_dict.pop(key, None) is not None]

    legacy_path = env_dict.pop("AGENT_RUNTIME_STATE_DB", None)
    if legacy_path and legacy_path != "/app/var/agent_runtime.db":
        raise ValueError("Перед обновлением перенеси нестандартный AGENT_RUNTIME_STATE_DB в штатный том")

    if env_dict.get("EMBEDDING_MODEL_NAME", "").strip() == "gemini-embedding-2":
        env_dict["EMBEDDING_MODEL_NAME"] = "vertex_ai/gemini-embedding-2"

    previous_db = env_dict.get("POSTGRES_DB") or "financial_agent"
    if previous_db != "admin_db":
        env_dict["POSTGRES_PREVIOUS_DB"] = previous_db
    env_dict["POSTGRES_DB"] = "admin_db"

    env_dict["ADMIN_DOMAIN"] = resolve_admin_domain(
        "ADMIN_DOMAIN", DEFAULT_ADMIN_DOMAIN, max_length=MAX_CN_LENGTH,
        raw_value=env_dict.get("ADMIN_DOMAIN", ""),
    )
    env_dict["ADMIN_LOCAL_DOMAIN"] = resolve_admin_domain(
        "ADMIN_LOCAL_DOMAIN", DEFAULT_ADMIN_LOCAL_DOMAIN, max_length=MAX_DNS_LENGTH,
        raw_value=env_dict.get("ADMIN_LOCAL_DOMAIN", ""),
    )
    parse_cors_allowed_origins_env(env_dict.get("CORS_ALLOWED_ORIGINS", ""))

    generated_info: dict[str, str] = {}
    if removed_deprecated:
        generated_info["REMOVED_DEPRECATED_KEYS"] = str(len(removed_deprecated))

    # 1. Генерация RSA пары для асимметричной подписи JWT в оперативной памяти (RS256)
    cur_jwt_priv = env_dict.get("JWT_PRIVATE_KEY", "").strip()
    cur_jwt_pub = env_dict.get("JWT_PUBLIC_KEY", "").strip()
    if (
        not cur_jwt_priv
        or not cur_jwt_pub
        or "change_this_rsa_private_key" in cur_jwt_priv
        or "BEGIN RSA PRIVATE KEY" in cur_jwt_priv
    ):
        priv_pem, pub_pem = generate_rsa_keypair()
        generated_info["JWT_KEY_ALGORITHM"] = "RS256 (2048-bit in-memory)"
    else:
        priv_pem = cur_jwt_priv.strip('"')
        pub_pem = cur_jwt_pub.strip('"')

    # 2. Мастер-ключ шифрования Data at Rest (AES-256-GCM)
    cur_enc_key = env_dict.get("DATA_ENCRYPTION_KEY", "")
    if is_repeated_token(cur_enc_key, _REPEATED_HEX_BLOCK):
        env_dict["DATA_ENCRYPTION_KEY"] = secrets.token_hex(32)
        generated_info["DATA_ENCRYPTION_KEY"] = "Сгенерирован новый 256-битный ключ AES-GCM"

    # 3. TOTP секрет для 2FA (RFC 6238)
    cur_totp = env_dict.get("ADMIN_TOTP_SECRET", "")
    if is_repeated_token(cur_totp, _WEAK_TOTP_BLOCK):
        env_dict["ADMIN_TOTP_SECRET"] = base64.b32encode(secrets.token_bytes(20)).decode("utf-8").rstrip("=")
        generated_info["ADMIN_TOTP_SECRET"] = "Сгенерирован новый Base32 TOTP секрет"

    # 4. Пароли инфраструктурных сервисов
    placeholders = {
        "POSTGRES_PASSWORD": ("change_this_strong_password_in_production", lambda: secrets.token_urlsafe(24)),
        "ADMIN_DB_PASSWORD": ("change_this_admin_db_password", lambda: secrets.token_hex(24)),
        "RUNTIME_DB_PASSWORD": ("change_this_runtime_db_password", lambda: secrets.token_hex(24)),
        "VECTOR_DB_PASSWORD": ("change_this_vector_db_password", lambda: secrets.token_hex(24)),
        "DOCUMENT_DB_PASSWORD": ("change_this_document_db_password", lambda: secrets.token_hex(24)),
        "RAG_API_DB_PASSWORD": ("change_this_rag_api_db_password", lambda: secrets.token_hex(24)),
        "REDIS_DOCUMENT_PASSWORD": ("change_this_redis_document_password", lambda: secrets.token_urlsafe(24)),
        "DOCUMENT_MINIO_PASSWORD": ("change_this_document_minio_password", lambda: secrets.token_hex(24)),
        "VECTOR_MINIO_PASSWORD": ("change_this_vector_minio_password", lambda: secrets.token_hex(24)),
        "ADMIN_SETUP_TOKEN": ("change_this_admin_setup_token", lambda: secrets.token_urlsafe(32)),
        "REDIS_PASSWORD": ("change_this_redis_password", lambda: secrets.token_urlsafe(24)),
        "REDIS_RAG_PASSWORD": ("change_this_redis_rag_password", lambda: secrets.token_urlsafe(24)),
        "PGADMIN_DEFAULT_PASSWORD": ("change_this_pgadmin_password", lambda: secrets.token_urlsafe(24)),
        "MINIO_ACCESS_KEY": ("minio_access_key_placeholder", lambda: secrets.token_hex(12)),
        "MINIO_SECRET_KEY": ("minio_secret_key_placeholder", lambda: secrets.token_urlsafe(32)),
        "CHROMA_AUTH_TOKEN": ("chroma_token_secret_placeholder", lambda: secrets.token_urlsafe(24)),
        "PROXY_APP_SECRET": ("change_this_proxy_app_secret", lambda: secrets.token_urlsafe(32)),
        "PROXY_RAG_SECRET": ("change_this_proxy_rag_secret", lambda: secrets.token_urlsafe(32)),
    }

    for key, (placeholder_val, gen_fn) in placeholders.items():
        cur_val = env_dict.get(key, "")
        if not cur_val or cur_val == placeholder_val:
            new_val = gen_fn()
            env_dict[key] = new_val
            generated_info[key] = "Сгенерирован надежный случайный пароль/токен"

    if env_dict.get("POSTGRES_USER") in {
        "admin_app", "vector_app", "document_app", "rag_api_app", "runtime_app",
        "bank_app", "invest_app", "digital_app",
    }:
        raise ValueError("Требуется отдельная роль владельца кластера PostgreSQL")
    database_passwords = [
        env_dict[key] for key in (
            "POSTGRES_PASSWORD", "ADMIN_DB_PASSWORD", "VECTOR_DB_PASSWORD",
            "RUNTIME_DB_PASSWORD", "DOCUMENT_DB_PASSWORD", "RAG_API_DB_PASSWORD",
        )
    ]
    if any(value.startswith("change_this_") for value in database_passwords):
        raise ValueError("Замени шаблонные пароли PostgreSQL")
    if len(set(database_passwords)) != len(database_passwords):
        raise ValueError("Каждой роли PostgreSQL необходим отдельный пароль")

    redis_passwords = [
        env_dict[key] for key in (
            "REDIS_PASSWORD", "REDIS_RAG_PASSWORD", "REDIS_DOCUMENT_PASSWORD",
        )
    ]
    if any(value.startswith("change_this_") for value in redis_passwords):
        raise ValueError("Замени шаблонные пароли Redis")
    if len(set(redis_passwords)) != len(redis_passwords):
        raise ValueError("Каждой учётной записи Redis необходим отдельный пароль")

    if env_dict["PROXY_APP_SECRET"] == env_dict["PROXY_RAG_SECRET"]:
        raise ValueError("PROXY_APP_SECRET и PROXY_RAG_SECRET должны различаться")

    # 5. MinIO KMS ключ (32 байта в кодировке Base64)
    cur_kms = env_dict.get("MINIO_KMS_SECRET_KEY", "")
    if is_known_weak_kms(cur_kms):
        kms_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        env_dict["MINIO_KMS_SECRET_KEY"] = f"financial-kms-key:{kms_b64}"
        generated_info["MINIO_KMS_SECRET_KEY"] = "Сгенерирован ключ MinIO KMS SSE-S3 (32 байта Base64)"

    # Записывает CN в окружение и не меняет сравнение субъектов в security.py,
    # потому что этот модуль правит другой проход.
    if not env_dict.get("ALLOWED_MTLS_SUBJECTS", "").strip():
        env_dict["ALLOWED_MTLS_SUBJECTS"] = issued_superadmin_common_name(project_dir)
        generated_info["ALLOWED_MTLS_SUBJECTS"] = "Заполнен CN клиента superadmin-workstation"

    # 6. Хэш пароля администратора
    cur_admin_hash = env_dict.get("ADMIN_PASSWORD_HASH", "")
    initial_admin_password = None
    if not cur_admin_hash or "eXampLeHaShValueForAdMinPassWordPlaceholder" in cur_admin_hash:
        try:
            import bcrypt
            initial_admin_password = f"Admin_{secrets.token_urlsafe(12)}!"
            env_dict["ADMIN_PASSWORD_HASH"] = bcrypt.hashpw(
                initial_admin_password.encode("utf-8"), bcrypt.gensalt()
            ).decode("utf-8")
        except Exception as error:
            raise RuntimeError(
                "Не удалось вычислить хэш пароля администратора, потому что пакет bcrypt недоступен."
            ) from error

    # 7. Парольная фраза Root CA (AES-256)
    cur_ca_pass = env_dict.get("ROOT_CA_PASSPHRASE", "")
    if not cur_ca_pass or cur_ca_pass.startswith("change_this_strong_root_ca_passphrase"):
        env_dict["ROOT_CA_PASSPHRASE"] = secrets.token_urlsafe(32)
        generated_info["ROOT_CA_PASSPHRASE"] = "Сгенерирована криптостойкая парольная фраза Root CA"

    # 8. Принудительные параметры Zero-Trust In-Transit TLS & RSA JWT
    env_dict["JWT_PRIVATE_KEY"] = f'"{priv_pem}"' if not priv_pem.startswith('"') else priv_pem
    env_dict["JWT_PUBLIC_KEY"] = f'"{pub_pem}"' if not pub_pem.startswith('"') else pub_pem
    env_dict["POSTGRES_SSLMODE"] = "verify-full"
    env_dict["REDIS_SSL"] = "true"
    env_dict["MINIO_SECURE"] = "true"
    env_dict["MINIO_SSE_ENABLED"] = "true"
    env_dict["MINIO_SSE_TYPE"] = env_dict.get("MINIO_SSE_TYPE", "s3")
    env_dict["CADDY_CLIENT_AUTH_MODE"] = "require_and_verify"
    env_dict["REQUIRE_MTLS"] = env_dict.get("REQUIRE_MTLS", "true")
    env_dict["REQUIRE_2FA"] = env_dict.get("REQUIRE_2FA", "true")
    env_dict["STRICT_SECURITY"] = env_dict.get("STRICT_SECURITY", "true")
    env_dict["FORCE_REGENERATE"] = env_dict.get("FORCE_REGENERATE", "false")

    for runtime_key, runtime_default in _AGENT_RUNTIME_DEFAULTS.items():
        if runtime_key == "AGENT_RUNTIME_CLIENT_ID":
            env_dict.setdefault(runtime_key, runtime_default)
        elif not env_dict.get(runtime_key, "").strip():
            env_dict[runtime_key] = runtime_default

    resolved_rag_sha = (rag_client_cert_sha256 or "").strip().lower()
    if resolved_rag_sha and not _SHA256_HEX_RE.fullmatch(resolved_rag_sha):
        raise ValueError("RAG_CLIENT_CERT_SHA256 должен содержать 64 hex-символа SHA-256.")
    if not resolved_rag_sha:
        resolved_rag_sha = resolve_rag_client_cert_sha256(project_dir)
    if resolved_rag_sha:
        if env_dict.get("RAG_CLIENT_CERT_SHA256", "").strip().lower() != resolved_rag_sha:
            env_dict["RAG_CLIENT_CERT_SHA256"] = resolved_rag_sha
            generated_info["RAG_CLIENT_CERT_SHA256"] = "Заполнен SHA-256 отпечаток сертификата rag_runtime"
    else:
        env_dict.setdefault("RAG_CLIENT_CERT_SHA256", "")

    # Перезаписывает или обновляет .env
    written_keys = set()
    output_lines = []

    # Сохраняет исходный порядок и комментарии
    for line in env_lines:
        line_s = line.strip()
        if line_s and not line_s.startswith("#") and "=" in line_s:
            k, _ = line_s.split("=", 1)
            k = k.strip()
            if k == "AGENT_RUNTIME_STATE_DB" or k in _DEPRECATED_ENV_KEYS:
                continue
            if k in env_dict:
                output_lines.append(_format_env_assignment(k, env_dict[k]))
                written_keys.add(k)
                continue
        output_lines.append(line)

    # Добавляет ключи, которых не было в исходном файле
    missing_keys = [k for k in env_dict if k not in written_keys]
    if missing_keys:
        output_lines.append("\n# Security Hardening & Zero-Trust In-Transit TLS\n")
        for k in missing_keys:
            output_lines.append(_format_env_assignment(k, env_dict[k]))

    with open(env_path, "w", encoding="utf-8") as f:
        f.writelines(output_lines)

    try:
        os.chmod(env_path, 0o600)
    except Exception:
        pass

    print("[+] Конфигурация безопасности .env успешно инициализирована (Zero-Trust TLS).")
    if initial_admin_password:
        password_path = store_initial_admin_password(project_dir, initial_admin_password, initial_password_file)
        generated_info["INITIAL_ADMIN_PASSWORD"] = "сохранён в файл с правами 0600"
        print(f"[+] Первичный пароль администратора записан в {password_path}.")
        print("    Логин: admin. Пароль в журнал не выводится.")

    return generated_info


if __name__ == "__main__":
    setup_vps()
