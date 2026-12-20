"""Выполняет деривацию ключей, шифрование данных при хранении и настройку MinIO SSE."""

import base64
import hashlib
import os
import sys
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    from minio import sse as minio_sse  # type: ignore
except ImportError:
    minio_sse = None

from src.common.logging import log_warning
from src.common.security.zeroize import secure_zero_memory


def _get_settings() -> Any | None:
    """Возвращает объект настроек приложения, если пакет app.security загружен."""
    facade = sys.modules.get("src.admin.servers.app.security")
    if facade is not None and hasattr(facade, "settings"):
        return facade.settings
    config = sys.modules.get("src.admin.servers.app.security.config")
    if config is not None and hasattr(config, "settings"):
        return config.settings
    return None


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
        _cfg = _get_settings()
        raw_key = (_cfg.DATA_ENCRYPTION_KEY if _cfg is not None else "") or os.getenv("DATA_ENCRYPTION_KEY", "")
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
    _cfg = _get_settings()
    _sse_enabled = (
        _cfg.is_minio_sse_enabled()
        if _cfg is not None
        else os.getenv("MINIO_SSE_ENABLED", "true").lower() in ("true", "1", "yes")
    )
    if sse_type is None and not _sse_enabled:
        return None

    _cfg_sse_type = _cfg.MINIO_SSE_TYPE if _cfg is not None else os.getenv("MINIO_SSE_TYPE", "s3")
    target_type = (sse_type or _cfg_sse_type or "s3").lower().strip()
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
        _cfg_ssec = _cfg.MINIO_SSE_C_KEY if _cfg is not None else os.getenv("MINIO_SSE_C_KEY", "")
        _cfg_dek = _cfg.DATA_ENCRYPTION_KEY if _cfg is not None else os.getenv("DATA_ENCRYPTION_KEY", "")
        key_source = customer_key or _cfg_ssec or _cfg_dek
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

