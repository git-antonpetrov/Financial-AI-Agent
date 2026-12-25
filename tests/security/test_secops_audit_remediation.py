"""
Проверяет устранение замечаний аудита безопасности административного API:
- SEC-07: запрет роли по умолчанию SUPERADMIN при отсутствии или невалидной роли в токене (401);
- SEC-10: строгая валидация режима STRICT_SECURITY (REQUIRE_MTLS, REQUIRE_2FA, слабые пароли и плейсхолдеры);
- SEC-11: поддержка Key ID (KID) в формате ENC2 с обратной совместимостью для legacy ENC1;
- SEC-16: обязательная проверка срока действия токена (exp);
- SEC-24: определение IP клиента и отказоустойчивый in-memory fallback rate limiter и блокировки входа при отказе Redis;
- SEC-26: деривация ключей derive_key (PBKDF2, HKDF и совместимость с SHA-256);
- mTLS middleware: блокировка сертификата из RAG_CLIENT_CERT_SHA256 (403) и закрытие /docs и /openapi.json при STRICT_SECURITY=true.
"""

import os
import uuid
from datetime import datetime, timezone, timedelta
from unittest.mock import patch
import pytest
import jwt
from fastapi import HTTPException, Request, status
from fastapi.testclient import TestClient

os.environ["POSTGRES_PASSWORD"] = "test_postgres_secret"

from src.admin.servers.app.security import (
    settings,
    config,
    decode_access_token,
    get_current_admin,
    encrypt_data_at_rest,
    decrypt_data_at_rest,
    derive_key,
    get_client_ip,
    check_rate_limit,
    is_login_failure_blocked,
    record_login_failure,
    clear_login_failures,
    MAGIC_ENCRYPTION_V1,
)
from src.admin.servers.app.security import rate_limit as rate_limit_module


# --- SEC-07: Запрет дефолтной роли SUPERADMIN ---

@pytest.mark.anyio
async def test_sec07_missing_role_raises_401():
    """Токен без клейма role отклоняется с HTTP 401 detail='Invalid or missing role in token'."""
    now = datetime.now(timezone.utc)
    raw_payload = {
        "sub": "admin",
        "type": "access",
        "iat": now,
        "exp": now + timedelta(minutes=15),
        "jti": str(uuid.uuid4()),
    }
    tok = jwt.encode(raw_payload, settings.PRIVATE_KEY, algorithm=settings.ALGORITHM)
    with pytest.raises(HTTPException) as exc:
        await get_current_admin(tok)
    assert exc.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert "Invalid or missing role in token" in exc.value.detail


@pytest.mark.anyio
async def test_sec07_invalid_role_raises_401():
    """Токен с неизвестной или некорректной ролью отклоняется с HTTP 401."""
    now = datetime.now(timezone.utc)
    raw_payload = {
        "sub": "admin",
        "role": "attacker_super_privilege",
        "type": "access",
        "iat": now,
        "exp": now + timedelta(minutes=15),
        "jti": str(uuid.uuid4()),
    }
    tok = jwt.encode(raw_payload, settings.PRIVATE_KEY, algorithm=settings.ALGORITHM)
    with pytest.raises(HTTPException) as exc:
        await get_current_admin(tok)
    assert exc.value.status_code == status.HTTP_401_UNAUTHORIZED
    assert "Invalid or missing role in token" in exc.value.detail


# --- SEC-10: Строгая валидация STRICT_SECURITY ---

def test_sec10_strict_security_requires_mtls():
    """При STRICT_SECURITY=true отсутствие REQUIRE_MTLS вызывает RuntimeError."""
    with patch.dict(os.environ, {"STRICT_SECURITY": "true", "REQUIRE_MTLS": "false"}):
        with patch.object(settings, "REQUIRE_MTLS", False):
            with pytest.raises(RuntimeError, match="STRICT_SECURITY: REQUIRE_MTLS must be true"):
                settings.validate_production_env()


def test_sec10_strict_security_requires_2fa():
    """При STRICT_SECURITY=true отсутствие REQUIRE_2FA вызывает RuntimeError."""
    with patch.dict(os.environ, {"STRICT_SECURITY": "true", "REQUIRE_MTLS": "true", "REQUIRE_2FA": "false"}):
        with patch.object(settings, "REQUIRE_MTLS", True):
            with patch.object(settings, "REQUIRE_2FA", False):
                with pytest.raises(RuntimeError, match="STRICT_SECURITY: REQUIRE_2FA must be true"):
                    settings.validate_production_env()


def test_sec10_strict_security_forbids_default_passwords():
    """При STRICT_SECURITY=true дефолтные пароли (change_me, admin123 и т.д.) вызывают отказ."""
    for weak in ["change_me", "secret", "admin123", "minioadmin"]:
        with patch.dict(os.environ, {
            "STRICT_SECURITY": "true",
            "REQUIRE_MTLS": "true",
            "REQUIRE_2FA": "true",
            "POSTGRES_PASSWORD": weak,
        }):
            with patch.object(settings, "REQUIRE_MTLS", True):
                with patch.object(settings, "REQUIRE_2FA", True):
                    with pytest.raises(RuntimeError, match="STRICT_SECURITY: insecure default password"):
                        settings.validate_production_env()


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("POSTGRES_PASSWORD", "change_this_strong_password_in_production"),
        ("ADMIN_DB_PASSWORD", "change_this_admin_db_password"),
        ("VECTOR_DB_PASSWORD", "change_this_vector_db_password"),
        ("RUNTIME_DB_PASSWORD", "change_this_runtime_db_password"),
        ("BANK_DB_PASSWORD", "change_this_bank_db_password"),
        ("INVEST_DB_PASSWORD", "change_this_invest_db_password"),
        ("DIGITAL_DB_PASSWORD", "change_this_digital_db_password"),
        ("REDIS_PASSWORD", "change_this_redis_password"),
        ("PGADMIN_DEFAULT_PASSWORD", "change_this_pgadmin_password"),
        ("MINIO_ACCESS_KEY", "minio_access_key_placeholder"),
        ("MINIO_SECRET_KEY", "minio_secret_key_placeholder"),
        ("CHROMA_AUTH_TOKEN", "chroma_token_secret_placeholder"),
        ("DATA_ENCRYPTION_KEY", "0123456789abcdef" * 4),
        ("MINIO_KMS_SECRET_KEY", "financial-kms-key:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="),
        ("ADMIN_TOTP_SECRET", "JBSWY3DPEHPK3PXP"),
    ],
)
def test_sec10_strict_security_rejects_example_placeholders(name, value):
    """При STRICT_SECURITY=true плейсхолдер из .env.example не принимается как секрет."""
    safe_key = "fedcba9876543210" * 4
    safe_totp = "MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK"
    safe_kms = "financial-kms-key:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="
    env = {
        "STRICT_SECURITY": "true",
        "REQUIRE_MTLS": "true",
        "REQUIRE_2FA": "true",
        "DATA_ENCRYPTION_KEY": safe_key,
        "ADMIN_TOTP_SECRET": safe_totp,
        "MINIO_KMS_SECRET_KEY": safe_kms,
        "MINIO_SSE_C_KEY": "c" * 32,
        "PROXY_APP_SECRET": "unit-proxy-secret-not-from-example",
        "POSTGRES_PASSWORD": "unit-postgres-password",
        "BANK_DB_PASSWORD": "unit-bank-password",
        "INVEST_DB_PASSWORD": "unit-invest-password",
        "DIGITAL_DB_PASSWORD": "unit-digital-password",
        "REDIS_PASSWORD": "unit-redis-password",
        "PGADMIN_DEFAULT_PASSWORD": "unit-pgadmin-password",
        "MINIO_ACCESS_KEY": "unit-minio-access",
        "MINIO_SECRET_KEY": "unit-minio-secret",
        "CHROMA_AUTH_TOKEN": "unit-chroma-token",
    }
    env[name] = value
    with patch.dict(os.environ, env):
        with patch.object(settings, "REQUIRE_MTLS", True), patch.object(settings, "REQUIRE_2FA", True):
            with patch.object(settings, "DATA_ENCRYPTION_KEY", env["DATA_ENCRYPTION_KEY"]):
                with patch.object(settings, "ADMIN_TOTP_SECRET", env["ADMIN_TOTP_SECRET"]):
                    with patch.object(settings, "MINIO_SSE_C_KEY", env["MINIO_SSE_C_KEY"]):
                        with patch.object(settings, "ADMIN_PASSWORD_HASH", ""):
                            with pytest.raises(RuntimeError, match=f"detected in {name}"):
                                settings.validate_production_env()


def test_placeholder_key_remains_allowed_when_strict_disabled(monkeypatch):
    """Тестовый ключ из примера остаётся допустимым, пока STRICT_SECURITY выключен."""
    from src.common.security.production_secrets import reject_known_placeholder_secrets

    monkeypatch.setenv("STRICT_SECURITY", "false")
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", "0123456789abcdef" * 4)
    reject_known_placeholder_secrets()


# --- SEC-11: Key ID (KID) и формат ENC2 ---

def test_sec11_enc2_with_kid_roundtrip():
    """Шифрование с указанием kid формирует заголовок ENC2:<kid>: и корректно расшифровывается."""
    key = b"K" * 32
    plaintext = b"Financial Secret Portfolio Balance: 100,000,000 RUB"

    # С Key ID (KID) -> формат ENC2
    encrypted = encrypt_data_at_rest(plaintext, key=key, kid="primary-2026")
    assert encrypted.startswith(b"ENC2:primary-2026:")
    decrypted = decrypt_data_at_rest(encrypted, key=key)
    assert decrypted == plaintext


def test_sec11_legacy_enc1_backward_compatibility():
    """Legacy пакеты формата ENC1 прозрачно расшифровываются."""
    key = b"L" * 32
    plaintext = b"Legacy encrypted data from previous version"

    # Без kid -> legacy ENC1
    legacy_enc = encrypt_data_at_rest(plaintext, key=key)
    assert legacy_enc.startswith(MAGIC_ENCRYPTION_V1)
    decrypted = decrypt_data_at_rest(legacy_enc, key=key)
    assert decrypted == plaintext


# --- SEC-16: Обязательная проверка exp в JWT ---

def test_sec16_jwt_decode_requires_exp():
    """Токен без поля exp отклоняется библиотекой jwt с ошибкой MissingRequiredClaimError."""
    # Создаем токен без поля exp
    payload_no_exp = {
        "sub": "admin",
        "role": "superadmin",
        "type": "access",
        "jti": str(uuid.uuid4())
    }
    tok = jwt.encode(payload_no_exp, settings.PRIVATE_KEY, algorithm=settings.ALGORITHM)
    with pytest.raises(jwt.MissingRequiredClaimError):
        decode_access_token(tok)


# --- SEC-26: Деривация ключей derive_key (PBKDF2 / HKDF / SHA-256) ---

def test_sec26_derive_key_methods():
    """derive_key поддерживает PBKDF2, HKDF и сохраняет совместимость с SHA-256."""
    passphrase = "Ultra-Secure-Master-Passphrase-2026"
    salt = b"test-custom-salt-12345"

    # 1. PBKDF2
    k_pbkdf2 = derive_key(passphrase, salt=salt, method="pbkdf2", iterations=1000)
    assert len(k_pbkdf2) == 32
    assert isinstance(k_pbkdf2, bytes)

    # 2. HKDF
    k_hkdf = derive_key(passphrase, salt=salt, method="hkdf")
    assert len(k_hkdf) == 32
    assert isinstance(k_hkdf, bytes)
    assert k_hkdf != k_pbkdf2

    # 3. Legacy SHA-256 совместимость
    import hashlib
    expected_sha = hashlib.sha256(passphrase.encode("utf-8")).digest()
    k_legacy = derive_key(passphrase, method="sha256")
    assert k_legacy == expected_sha


# --- SEC-24: get_client_ip и in-memory fallback при отказе Redis ---

def _make_request(
    *,
    headers: list[tuple[bytes, bytes]] | None = None,
    client: tuple[str, int] | None = None,
) -> Request:
    """Создаёт минимальный объект Request для проверки извлечения IP клиента."""
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": headers or [],
            "client": client,
        }
    )


def test_get_client_ip_uses_last_forwarded_ip_and_fallbacks():
    """Выбирает последний IP из X-Forwarded-For от Caddy и откатывается на client.host и 127.0.0.1."""
    # Защита от подставного первого IP: Caddy добавляет реальный адрес клиента в конец списка.
    req_forwarded = _make_request(
        headers=[(b"x-forwarded-for", b"203.0.113.99, 198.51.100.42")],
        client=("192.0.2.10", 50000),
    )
    assert get_client_ip(req_forwarded) == "198.51.100.42"

    # Невалидный последний адрес в X-Forwarded-For -> fallback на request.client.host.
    req_invalid_xff = _make_request(
        headers=[(b"x-forwarded-for", b"203.0.113.99, not-an-ip")],
        client=("192.0.2.15", 50001),
    )
    assert get_client_ip(req_invalid_xff) == "192.0.2.15"

    # Без X-Forwarded-For -> использует request.client.host.
    req_direct = _make_request(client=("192.0.2.20", 50002))
    assert get_client_ip(req_direct) == "192.0.2.20"

    # Невалидный client.host или отсутствие client -> fallback на 127.0.0.1.
    assert get_client_ip(_make_request(client=("testclient", 50003))) == "127.0.0.1"
    assert get_client_ip(_make_request(client=None)) == "127.0.0.1"


def test_rate_limit_and_login_failures_fallback_to_memory_on_redis_error(monkeypatch):
    """Переключает check_rate_limit и is_login_failure_blocked на in-memory fallback при отказе Redis."""

    class _BrokenRedis:
        """Имитирует недоступный Redis, поднимающий ConnectionError на каждой операции."""

        def incr(self, *_args, **_kwargs):
            raise ConnectionError("redis unavailable")

        def get(self, *_args, **_kwargs):
            raise ConnectionError("redis unavailable")

        def delete(self, *_args, **_kwargs):
            raise ConnectionError("redis unavailable")

    monkeypatch.setattr(config, "redis_client", _BrokenRedis())
    monkeypatch.setattr(rate_limit_module, "_in_memory_rate_limits", {})
    monkeypatch.setattr(rate_limit_module, "_in_memory_login_failures", {})

    rl_key = f"test:rl:{uuid.uuid4()}"
    assert check_rate_limit(rl_key, max_requests=2, window_seconds=60) is True
    assert check_rate_limit(rl_key, max_requests=2, window_seconds=60) is True
    assert check_rate_limit(rl_key, max_requests=2, window_seconds=60) is False

    fail_key = f"test:login_fail:{uuid.uuid4()}"
    assert is_login_failure_blocked(fail_key) is False
    for _ in range(4):
        record_login_failure(fail_key)
        assert is_login_failure_blocked(fail_key) is False

    record_login_failure(fail_key)
    assert is_login_failure_blocked(fail_key) is True

    clear_login_failures(fail_key)
    assert is_login_failure_blocked(fail_key) is False


# --- mTLS middleware: блокировка RAG-сертификата и закрытие /docs, /openapi.json в STRICT_SECURITY ---

def test_mtls_middleware_rejects_rag_client_certificate_with_403(monkeypatch):
    """Возвращает 403 при предъявлении клиентского сертификата с отпечатком из RAG_CLIENT_CERT_SHA256."""
    from src.admin.servers.app.app import app

    rag_fingerprint = "ab" * 32
    monkeypatch.setenv("RAG_CLIENT_CERT_SHA256", rag_fingerprint)
    monkeypatch.setenv("PROXY_APP_SECRET", "unit-test-proxy-secret")

    client = TestClient(app)
    resp = client.get(
        "/health",
        headers={
            "X-Proxy-Secret": "unit-test-proxy-secret",
            "X-Client-Cert-Verify": "SUCCESS",
            "X-Client-Cert-Fingerprint": rag_fingerprint.upper(),
        },
    )
    assert resp.status_code == status.HTTP_403_FORBIDDEN
    assert "только для чтения базы знаний" in resp.json()["detail"]


def test_mtls_middleware_disables_public_docs_and_openapi_when_strict_security(monkeypatch):
    """При STRICT_SECURITY=true маршруты /docs и /openapi.json недоступны без mTLS (401/404)."""
    from src.admin.servers.app.app import app
    from src.admin.servers.shared.security._state import _strict_security_enabled

    client = TestClient(app)
    monkeypatch.setattr(settings, "REQUIRE_MTLS", True)
    monkeypatch.setenv("STRICT_SECURITY", "true")

    assert _strict_security_enabled() is True
    assert client.get("/health").status_code == status.HTTP_200_OK
    assert client.get("/docs").status_code in (status.HTTP_401_UNAUTHORIZED, status.HTTP_404_NOT_FOUND)
    assert client.get("/openapi.json").status_code in (status.HTTP_401_UNAUTHORIZED, status.HTTP_404_NOT_FOUND)

    monkeypatch.setenv("STRICT_SECURITY", "false")
    assert _strict_security_enabled() is False
    assert client.get("/docs").status_code == status.HTTP_200_OK
    assert client.get("/openapi.json").status_code == status.HTTP_200_OK
