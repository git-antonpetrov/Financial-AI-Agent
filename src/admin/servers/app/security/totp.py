"""Реализует двухфакторную аутентификацию TOTP (RFC 6238) и генерацию QR-кодов."""

import base64
import hashlib
import hmac
import secrets
import struct
import time

try:
    import pyotp
except ImportError:
    pyotp = None

from src.admin.servers.shared.security._state import get_redis_blacklist
from src.common.logging import log_warning


def totp_setting_key(username: str) -> str:
    """Возвращает единый ключ хранения TOTP-секрета пользователя в настройках."""
    normalized = (username or "admin").strip()
    return "ADMIN_TOTP_SECRET" if normalized.lower() == "admin" else f"{normalized.upper()}_TOTP_SECRET"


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
    client = redis_conn or get_redis_blacklist()
    if client:
        try:
            client.setex(f"auth:2fa_pending:{username}", ttl_seconds, secret)
        except Exception as e:
            log_warning("2FA", f"Не удалось сохранить временный TOTP-секрет в Redis: {e}")
    _pending_totp_cache[username] = (secret, time.time() + ttl_seconds)


def get_pending_totp_secret(username: str, redis_conn=None) -> str | None:
    """Извлекает временный TOTP-секрет из Redis или локального кэша, если срок действия не истек."""
    client = redis_conn or get_redis_blacklist()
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
    client = redis_conn or get_redis_blacklist()
    if client:
        try:
            client.delete(f"auth:2fa_pending:{username}")
        except Exception as e:
            log_warning("2FA", f"Не удалось удалить временный TOTP-секрет из Redis: {e}")
    _pending_totp_cache.pop(username, None)
