"""
Тесты для механизма шифрования данных при хранении (Data at Rest Encryption).
Проверяют криптографические примитивы AES-256-GCM, конвертное шифрование,
защиту от подделки (tamper detection), SQLAlchemy-тип EncryptedText,
конфигурацию MinIO SSE (SSE-S3, SSE-C) и настройки docker-compose.
"""

import base64
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

from minio import Minio
from minio.error import S3Error
from minio.sse import SseCustomerKey, SseS3
import pytest
import yaml

from src.admin.document_processing import Document
from src.admin.servers.rag.workers.shared.worker_store import open_store
from src.admin.servers.app.security import (
    MAGIC_ENCRYPTION_V1,
    Settings,
    decrypt_data_at_rest,
    decrypt_text_at_rest,
    encrypt_data_at_rest,
    encrypt_text_at_rest,
    get_minio_sse,
    resolve_encryption_key,
)
from src.admin.servers.shared.db.custom_types import EncryptedText


# --- ТЕСТЫ КРИПТОГРАФИЧЕСКИХ ПРИМИТИВОВ (AES-256-GCM) ---

def test_encrypt_decrypt_bytes_roundtrip():
    """Проверяет успешное шифрование и расшифровку байтовых данных разного размера."""
    key = b"0" * 32
    test_payloads = [
        b"",
        b"A",
        b"Financial Account Balance: 1500000.50 RUB",
        os.urandom(1024),      # 1 KB
        os.urandom(64 * 1024), # 64 KB
    ]
    for payload in test_payloads:
        ciphertext = encrypt_data_at_rest(payload, key=key)
        assert ciphertext.startswith(MAGIC_ENCRYPTION_V1)
        assert len(ciphertext) >= len(MAGIC_ENCRYPTION_V1) + 12 + len(payload) + 16
        decrypted = decrypt_data_at_rest(ciphertext, key=key)
        assert decrypted == payload


def test_encrypt_decrypt_text_roundtrip():
    """Проверяет успешное шифрование и расшифровку текстовых строк (UTF-8, кириллица, спецсимволы)."""
    key = "a" * 64  # Hex key
    texts = [
        "Тестовый финансовый договор № 123-ФЗ",
        "Confidential client metadata: {'id': 999, 'role': 'treasury'}",
        r"Специальные символы: !@#$%^&*()_+{}[]|\:;<>?,./~`'\" \n\t\r",
        "Emoji и мультиязычный текст: 💳 💰 🏦 Alpha & Omega",
    ]
    for text in texts:
        encrypted_b64 = encrypt_text_at_rest(text, key=key)
        assert isinstance(encrypted_b64, str)
        decrypted_text = decrypt_text_at_rest(encrypted_b64, key=key)
        assert decrypted_text == text


def test_associated_data_aead_validation():
    """Проверяет аутентифицированное шифрование с ассоциированными данными (AEAD AAD)."""
    key = b"K" * 32
    payload = b"Transfer 5,000,000 RUB from Acc1 to Acc2"
    aad = b"transaction-id-998877"

    # 1. Корректное совпадение AAD
    ciphertext = encrypt_data_at_rest(payload, key=key, associated_data=aad)
    decrypted = decrypt_data_at_rest(ciphertext, key=key, associated_data=aad)
    assert decrypted == payload

    # 2. Несовпадение AAD приводит к отказу расшифровки
    wrong_aad = b"transaction-id-000000"
    with pytest.raises(ValueError, match="Ошибка расшифровки"):
        decrypt_data_at_rest(ciphertext, key=key, associated_data=wrong_aad)

    # 3. Отсутствие AAD при расшифровке приводит к отказу
    with pytest.raises(ValueError, match="Ошибка расшифровки"):
        decrypt_data_at_rest(ciphertext, key=key, associated_data=None)


def test_tamper_detection_and_integrity():
    """Проверяет обнаружение любых модификаций шифротекста, тега аутентификации или заголовка."""
    key = b"Z" * 32
    original_data = b"Secret corporate balance sheet"
    ciphertext = bytearray(encrypt_data_at_rest(original_data, key=key))

    # 1. Повреждение заголовка MAGIC
    tampered_magic = bytearray(ciphertext)
    tampered_magic[0] = ord("X")
    with pytest.raises(ValueError, match="Неподдерживаемый формат"):
        decrypt_data_at_rest(bytes(tampered_magic), key=key)

    # 2. Повреждение случайного Nonce (байты 4-15)
    tampered_nonce = bytearray(ciphertext)
    tampered_nonce[5] ^= 0x01
    with pytest.raises(ValueError, match="Ошибка расшифровки"):
        decrypt_data_at_rest(bytes(tampered_nonce), key=key)

    # 3. Повреждение тела шифротекста
    tampered_body = bytearray(ciphertext)
    tampered_body[20] ^= 0x01
    with pytest.raises(ValueError, match="Ошибка расшифровки"):
        decrypt_data_at_rest(bytes(tampered_body), key=key)

    # 4. Повреждение тега аутентификации (последние 16 байт)
    tampered_tag = bytearray(ciphertext)
    tampered_tag[-1] ^= 0xFF
    with pytest.raises(ValueError, match="Ошибка расшифровки"):
        decrypt_data_at_rest(bytes(tampered_tag), key=key)

    # 5. Усеченный пакет
    with pytest.raises(ValueError, match="длина пакета меньше минимально допустимой"):
        decrypt_data_at_rest(b"ENC11234", key=key)

    # 6. Некорректный тип входных данных
    with pytest.raises(TypeError):
        encrypt_data_at_rest(12345, key=key)  # type: ignore
    with pytest.raises(TypeError):
        decrypt_data_at_rest("not_bytes", key=key)  # type: ignore


def test_decrypt_with_wrong_key_fails():
    """Проверяет невозможность расшифровки данных чужим ключом."""
    key_alice = b"A" * 32
    key_bob = b"B" * 32
    ciphertext = encrypt_data_at_rest(b"Confidential financial statement", key=key_alice)

    with pytest.raises(ValueError, match="Ошибка расшифровки"):
        decrypt_data_at_rest(ciphertext, key=key_bob)


def test_resolve_encryption_key_formats():
    """Проверяет поддержку всех форматов ключа: raw bytes, hex, base64, passphrase, fallback."""
    # 1. Raw 32 bytes
    k_bytes = b"1" * 32
    assert resolve_encryption_key(k_bytes) == k_bytes

    # Некорректный размер байтов
    with pytest.raises(ValueError, match="должен быть ровно 32 байта"):
        resolve_encryption_key(b"too_short")

    # 2. Hex 64 символа
    k_hex = "01" * 32
    res_hex = resolve_encryption_key(k_hex)
    assert len(res_hex) == 32
    assert res_hex == bytes.fromhex(k_hex)

    # 3. Base64 строка
    k_b64 = base64.b64encode(b"B" * 32).decode("ascii")
    assert resolve_encryption_key(k_b64) == b"B" * 32

    # 4. Произвольная кодовая фраза (деривация через SHA-256)
    k_pass = "Enterprise-Master-Passphrase-2026"
    import hashlib
    assert resolve_encryption_key(k_pass) == hashlib.sha256(k_pass.encode("utf-8")).digest()

    # 5. Пустая строка вызывает ошибку
    with pytest.raises(ValueError, match="не может быть пустой"):
        resolve_encryption_key("")

    # 6. Некорректный тип вызывает TypeError
    with pytest.raises(TypeError):
        resolve_encryption_key(12345)  # type: ignore


# --- ТЕСТЫ SQLALCHEMY ENCRYPTEDTEXT ТИПА ---

def test_sqlalchemy_encrypted_text_type_decorator():
    """Проверяет работу SQLAlchemy TypeDecorator EncryptedText: шифрование и отклонение открытого текста."""
    enc_type = EncryptedText()

    # 1. Шифрование при записи (bind_param)
    plain_val = "Секретный номер банковского счёта 40817810000000001234"
    bound_val = enc_type.process_bind_param(plain_val, None)
    assert isinstance(bound_val, str)
    assert bound_val != plain_val
    # Проверяем, что результат декодируется как наш ENC1 envelope
    raw_dec = base64.urlsafe_b64decode(bound_val.encode("ascii"))
    assert raw_dec.startswith(MAGIC_ENCRYPTION_V1)

    # 2. Расшифровка при чтении (result_value)
    read_val = enc_type.process_result_value(bound_val, None)
    assert read_val == plain_val

    # 3. Отклоняет открытый текст.
    with pytest.raises(ValueError):
        enc_type.process_result_value("Устаревшая запись в открытом виде", None)

    # 4. Обработка None
    assert enc_type.process_bind_param(None, None) is None
    assert enc_type.process_result_value(None, None) is None


# --- ТЕСТЫ MINIO SERVER-SIDE ENCRYPTION (SSE) ---

def test_minio_sse_configuration_modes():
    """Проверяет генерацию параметров ServerSideEncryption для MinIO client."""
    # 1. Принудительный режим SSE-S3
    sse_s3 = get_minio_sse(sse_type="s3")
    assert isinstance(sse_s3, SseS3) or sse_s3.headers() == {"X-Amz-Server-Side-Encryption": "AES256"}
    assert sse_s3.headers() == {"X-Amz-Server-Side-Encryption": "AES256"}

    # 2. Принудительный режим SSE-C с кастомным ключом
    cust_key = b"C" * 32
    sse_c = get_minio_sse(sse_type="ssec", customer_key=cust_key)
    assert isinstance(sse_c, SseCustomerKey) or "X-Amz-Server-Side-Encryption-Customer-Key" in sse_c.headers()
    c_headers = sse_c.headers()
    assert c_headers["X-Amz-Server-Side-Encryption-Customer-Algorithm"] == "AES256"
    assert "X-Amz-Server-Side-Encryption-Customer-Key" in c_headers

    # 3. Отключенный режим
    assert get_minio_sse(sse_type="none") is None
    assert get_minio_sse(sse_type="disabled") is None


@pytest.mark.parametrize("mode", ["s3", "ssec"])
def test_registry_upload_sse(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    """Проверяет шифрование при записи оригинала v2 и контрольном чтении из MinIO."""
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", "ab" * 32)
    monkeypatch.setenv("MINIO_SSE_TYPE", mode)
    monkeypatch.setenv("MINIO_SSE_C_KEY", "cd" * 32)
    client = Minio("localhost")
    data = b"example"
    response = Mock()
    response.read.side_effect = [data, b""]
    missing = S3Error(None, "NoSuchKey", "missing", "file", "request", "host")
    client.get_object = Mock(side_effect=[missing, response])
    client.put_object = Mock()
    store = open_store(Mock(), client)
    monkeypatch.setattr(store.registry, "create_revision", lambda *args, **kwargs: kwargs["ensure_original"]())
    document = Document(
        document_id=str(uuid4()), filename="file.txt", actual_format="txt", original_sha256=sha256(data).hexdigest()
    )
    store.register(document, str(uuid4()), BytesIO(data))
    client.put_object.assert_called_once()
    encryption = client.put_object.call_args.kwargs["sse"]
    if mode == "ssec":
        assert encryption.headers() == SseCustomerKey(bytes.fromhex("cd" * 32)).headers()
        assert client.get_object.call_args.kwargs["ssec"] is encryption
    else:
        assert isinstance(encryption, SseS3)
        assert client.get_object.call_args.kwargs["ssec"] is None


# --- ТЕСТЫ DOCKER-COMPOSE И ПЕРЕМЕННЫХ ОКРУЖЕНИЯ ---

def test_docker_compose_encryption_configuration():
    """Проверяет наличие настроек Data at Rest и KMS в файле docker-compose.yml."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    assert compose_path.exists(), "docker-compose.yml не найден"

    with open(compose_path, "r", encoding="utf-8") as f:
        compose = yaml.safe_load(f)

    services = compose["services"]

    # 1. Проверка MinIO KMS
    minio_env = services["minio"]["environment"]
    assert any("MINIO_KMS_SECRET_KEY" in env for env in minio_env), "MinIO должен содержать MINIO_KMS_SECRET_KEY"

    # 2. Проверка Admin Server
    admin_env = services["app-server"]["environment"]
    assert any("DATA_ENCRYPTION_KEY" in env for env in admin_env), "app-server должен содержать DATA_ENCRYPTION_KEY"
    assert any("MINIO_SSE_ENABLED" in env for env in admin_env), "app-server должен содержать MINIO_SSE_ENABLED"

    # 3. Проверка Vector Worker
    worker_env = services["vector-worker"]["environment"]
    assert any("DATA_ENCRYPTION_KEY" in env for env in worker_env), "vector-worker должен содержать DATA_ENCRYPTION_KEY"
    assert any("MINIO_SSE_C_KEY" in env for env in worker_env), "vector-worker должен содержать MINIO_SSE_C_KEY"


def test_validate_production_env_requires_data_encryption_key():
    """Проверяет, что validate_production_env() требует DATA_ENCRYPTION_KEY для прома."""
    settings = Settings()

    # Сохраняем исходное окружение
    saved_env = {k: os.environ.get(k) for k in [
        "JWT_PRIVATE_KEY", "JWT_PRIVATE_KEY_PATH", "ADMIN_TOTP_SECRET",
        "DATA_ENCRYPTION_KEY"
    ]}

    try:
        # Устанавливаем все ключи кроме DATA_ENCRYPTION_KEY
        os.environ["JWT_PRIVATE_KEY"] = settings.PRIVATE_KEY
        os.environ["ADMIN_TOTP_SECRET"] = "JBSWY3DPEHPK3PXP"
        os.environ.pop("DATA_ENCRYPTION_KEY", None)
        settings.DATA_ENCRYPTION_KEY = ""

        with pytest.raises(RuntimeError) as exc_info:
            settings.validate_production_env()
        assert "DATA_ENCRYPTION_KEY" in str(exc_info.value)
    finally:
        for k, v in saved_env.items():
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)
