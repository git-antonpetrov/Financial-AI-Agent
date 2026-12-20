"""Реализует защиту от повторов nonce, проверку цифровых подписей и подпись квитанций."""

import base64
import hashlib
import os
import threading
import time

from src.admin.servers.shared.security._state import (
    _strict_security_enabled,
    get_redis_blacklist,
    get_settings,
)
from src.common.logging import log_error, log_warning


def calculate_key_fingerprint(public_key_pem: str) -> str:
    """Вычисляет SHA-256 отпечаток публичного ключа для идентификации и аудита."""
    try:
        clean_pem = public_key_pem.strip()
        digest = hashlib.sha256(clean_pem.encode("utf-8")).hexdigest()
        return f"sha256:{digest[:16]}"
    except Exception:
        return "sha256:unknown"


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

    client = redis_conn or get_redis_blacklist()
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
    client = redis_conn or get_redis_blacklist()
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

        key_pem = private_key_pem or get_settings().PRIVATE_KEY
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
