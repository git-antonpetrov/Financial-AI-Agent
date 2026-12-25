"""Проверяет mTLS-заголовки прокси, пиннинг сертификатов и списки отзыва в Redis."""

import hmac
import os
import re
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request, status

from src.admin.servers.shared.security._state import (
    _redis_unavailable,
    _strict_security_enabled,
    get_redis_blacklist,
    get_settings,
)
from src.common.logging import log_warning

# Локальное хранилище отозванных сертификатов и ключей для тестов и отказоустойчивости при сбое Redis.
_revoked_certs_memory: set[str] = set()


async def run_revocation_listener(redis_client_instance=None):
    """
    Фоновый асинхронный подписчик на Redis-канал 'security:revocations'.
    Обеспечивает мгновенную (0 секунд) синхронизацию кэша _revoked_certs_memory при отзывах/восстановлениях.
    """
    client = redis_client_instance or get_redis_blacklist()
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


def extract_cn_from_subject(subject: str | None) -> str | None:
    """Извлекает Common Name (CN) из строки Subject сертификата (например, 'CN=admin-client,O=FinancialAI')."""
    if not subject:
        return None
    match = re.search(r"(?:^|[\/,\s])CN\s*=\s*([^,\/]+)", subject, re.IGNORECASE)
    if match:
        return match.group(1).strip()
    return None


def resolve_proxy_secret(proxy_secret_env: str = "PROXY_APP_SECRET") -> str:
    """Возвращает только собственный секрет указанного прокси."""
    return os.getenv(proxy_secret_env, "").strip()


def parse_mtls_client_certificate(request: Request, *, proxy_secret_env: str = "PROXY_APP_SECRET") -> dict[str, Any]:
    """
    Извлекает и нормализует метаданные mTLS клиентского сертификата из HTTP-заголовков reverse proxy (Caddy/Nginx).
    Обеспечивает валидацию X-Proxy-Secret для исключения спуфинга mTLS-заголовков внутри сети.
    """
    proxy_secret = resolve_proxy_secret(proxy_secret_env)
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


def _fingerprint_variants(fingerprint: str) -> tuple[str, ...]:
    """Возвращает нормализованные варианты отпечатка: канонический без префикса sha256: и с ним."""
    cleaned = str(fingerprint).strip().lower()
    if not cleaned:
        return ()
    bare = cleaned.removeprefix("sha256:")
    if not bare:
        return (cleaned,)
    return (bare, f"sha256:{bare}")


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
    client = redis_conn or get_redis_blacklist()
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
        variants = _fingerprint_variants(fingerprint)
        if variants:
            fp_canonical = variants[0]
            _revoked_certs_memory.add(f"fp:{fp_canonical}")
            publications.append((f"revoked:cert:fp:{fp_canonical}", f"fp:{fp_canonical}"))
            publications.append((f"revoked:cert:{fp_canonical}", f"fp:{fp_canonical}"))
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
    client = redis_conn or get_redis_blacklist()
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
        for fp_variant in _fingerprint_variants(fingerprint):
            if f"fp:{fp_variant}" in _revoked_certs_memory:
                return True
            if client:
                try:
                    if _certificate_revocation_key_exists(
                        client, f"revoked:cert:fp:{fp_variant}", require_redis=require_redis
                    ) or _certificate_revocation_key_exists(
                        client, f"revoked:cert:{fp_variant}", require_redis=require_redis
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
    from src.common.security.crl import client_serial_is_revoked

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


def verify_client_certificate_revocation(
    cert_info: dict[str, Any], *, strict: bool = False, redis_conn: Any = None
) -> None:
    """Проверяет отзыв сертификата в подписанном CRL и в Redis."""
    _reject_revoked_client_certificate(cert_info, require_crl=strict)
    serial = cert_info.get("serial")
    fingerprint = cert_info.get("fingerprint")
    if not serial and not fingerprint:
        return
    revoked = is_certificate_revoked_in_redis(serial, fingerprint, redis_conn=redis_conn, require_redis=strict)
    if revoked:
        log_warning("mTLS", f"Отказ в доступе: клиентский сертификат (serial: {serial}) отозван")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Клиентский сертификат mTLS отозван (Certificate has been revoked)",
        )


def rag_client_fingerprint(*, driver: bool = False) -> str:
    """Возвращает SHA-256-отпечаток клиентского сертификата чтения корпуса из env или файла."""
    setting = "RAG_DRIVER_CERT_SHA256" if driver else "RAG_CLIENT_CERT_SHA256"
    default = "/certs/rag_driver.sha256" if driver else "/certs/rag_runtime.sha256"
    value = os.getenv(setting, "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{64}", value):
        return value
    pin_file = Path(os.getenv(setting + "_FILE", default))
    if pin_file.is_file():
        try:
            raw = pin_file.read_text(encoding="utf-8").strip()
            candidate = raw.split()[0].lower() if raw else ""
            if re.fullmatch(r"[0-9a-f]{64}", candidate):
                return candidate
        except OSError:
            return ""
    return ""


def verify_rag_client_certificate(request: Request, *, redis_conn: Any) -> dict[str, Any]:
    """Требует проверенный Caddy сертификат, выделенный для чтения корпуса."""
    from src.common.wire.rag import REPORT_PATH, REQUEST_PATH

    driver = request.url.path not in (REPORT_PATH, REQUEST_PATH)
    fingerprint = rag_client_fingerprint(driver=driver)
    if not fingerprint or fingerprint == rag_client_fingerprint(driver=not driver):
        raise HTTPException(status_code=503, detail="Поиск по базе знаний не настроен")
    cert_info = parse_mtls_client_certificate(request, proxy_secret_env="PROXY_RAG_SECRET")
    presented = (cert_info.get("fingerprint") or "").lower()
    if not cert_info["verified"] or not cert_info.get("serial") or not hmac.compare_digest(presented, fingerprint):
        raise HTTPException(status_code=403, detail="Сертификат клиента поиска не авторизован")
    if not redis_conn:
        raise HTTPException(status_code=503, detail="Проверка отзыва сертификата недоступна")
    verify_client_certificate_revocation(cert_info, strict=True, redis_conn=redis_conn)
    return cert_info


def verify_mtls_client_certificate(request: Request, *, proxy_secret_env: str = "PROXY_APP_SECRET") -> dict[str, Any]:
    """Проверяет отзыв, валидацию и белые списки сертификатов администратора."""
    cert_info = parse_mtls_client_certificate(request, proxy_secret_env=proxy_secret_env)
    verify_client_certificate_revocation(cert_info)

    cfg = get_settings()
    require_mtls = (
        cfg.REQUIRE_MTLS if cfg is not None else os.getenv("REQUIRE_MTLS", "true").lower() in ("true", "1", "yes")
    )
    if not require_mtls:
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
    allowed_subjects = cfg.ALLOWED_MTLS_SUBJECTS if cfg is not None else []
    allowed_issuers = cfg.ALLOWED_MTLS_ISSUERS if cfg is not None else []
    if strict_security and not allowed_subjects:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="В строгом режиме список ALLOWED_MTLS_SUBJECTS не может быть пустым",
        )

    # Проверка разрешенных субъектов (Common Name или полный Subject)
    if allowed_subjects:
        client_cn = cert_info.get("common_name") or ""
        client_subj = cert_info.get("subject") or ""
        is_subject_allowed = any(
            allowed == client_cn or allowed == client_subj
            for allowed in allowed_subjects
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
    if allowed_issuers:
        client_issuer = cert_info.get("issuer") or ""
        issuer_cn = extract_cn_from_subject(client_issuer) or ""
        is_issuer_allowed = any(
            allowed == client_issuer or allowed == issuer_cn
            for allowed in allowed_issuers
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

