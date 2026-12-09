import base64
import hashlib
import math
import os
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from src.common.production_secrets import strict_security_enabled
from src.simulations.core.utils.console_logger import log_warning


class NonceStoreUnavailable(RuntimeError):
    """Redis не подтвердил уникальность nonce, и строгий режим запрещает память."""


class NonceStore:
    """
    Хранилище одноразовых nonce для защиты от атак повторного воспроизведения (Replay Attacks).
    Поддерживает Redis с автоматическим переключением на потокобезопасную память (TTL cache).
    """

    def __init__(self, redis_client=None, default_ttl: int = 300, *, namespace: str = "enclave"):
        """Открывает хранилище с отдельным префиксом для каждого протокола подписи."""
        self.default_ttl = default_ttl
        self._key_prefix = f"{namespace}:nonce:"
        self.redis_client = redis_client
        if self.redis_client is None:
            try:
                from src.common.redis_factory import open_redis_or_none, redis_connection_kwargs

                redis_host = os.getenv("REDIS_HOST", "redis")
                redis_port = int(os.getenv("REDIS_PORT", "6379"))
                redis_password = os.getenv("REDIS_PASSWORD", "")
                redis_ssl = os.getenv("REDIS_SSL", "true").lower() in ("true", "1", "yes")
                redis_ca = os.getenv("REDIS_SSL_CA_CERTS", "/certs/ca.crt")
                self.redis_client = open_redis_or_none(
                    **redis_connection_kwargs(
                        redis_host,
                        redis_port,
                        redis_password,
                        use_ssl=redis_ssl,
                        ca_file=redis_ca,
                    )
                )
            except Exception:
                self.redis_client = None
        self._memory_cache: dict[str, float] = {}
        self._lock = threading.Lock()

    def record_nonce_if_new(self, nonce: str, ttl: int | None = None) -> bool:
        """
        Пытается атомарно записать nonce.
        Возвращает True, если nonce уникален и успешно записан.
        Возвращает False, если nonce уже использовался (Replay Attack).
        """
        if not nonce or not nonce.strip():
            return False

        nonce = nonce.strip()
        actual_ttl = ttl or self.default_ttl

        if self.redis_client is None and strict_security_enabled():
            raise NonceStoreUnavailable("Проверка nonce недоступна")

        # 1. Попытка через Redis, если подключен
        if self.redis_client is not None:
            try:
                key = self._key_prefix + nonce
                # set nx=True возвращает True/OK только если ключа не существовало,
                # и None/False если ключ уже существует
                success = self.redis_client.set(key, "1", ex=actual_ttl, nx=True)
                if success in (True, 1, "OK", b"OK"):
                    return True
                if success in (False, None):
                    return False
                raise RuntimeError("Redis вернул неизвестный результат сохранения nonce")
            except Exception as e:
                if strict_security_enabled():
                    log_warning("NonceStore", "Redis недоступен для проверки nonce")
                    raise NonceStoreUnavailable("Проверка nonce недоступна") from e
                log_warning(
                    "NonceStore",
                    "Redis недоступен для проверки nonce, используется память процесса",
                )

        # 2. Потокобезопасная проверка в оперативной памяти
        now = time.time()
        with self._lock:
            # Очистка устаревших nonce
            expired_keys = [k for k, exp in self._memory_cache.items() if exp <= now]
            for k in expired_keys:
                del self._memory_cache[k]

            if nonce in self._memory_cache:
                return False  # Уже существует

            self._memory_cache[nonce] = now + actual_ttl
            return True

    def discard_nonce(self, nonce: str) -> None:
        """Сбрасывает зарезервированный nonce при сбое валидации подписи (защита от DoS по сожжению nonce)."""
        if not nonce or not nonce.strip():
            return
        nonce = nonce.strip()
        if self.redis_client is not None:
            try:
                self.redis_client.delete(self._key_prefix + nonce)
            except Exception:
                pass
        with self._lock:
            self._memory_cache.pop(nonce, None)

    def clear(self) -> None:
        """Очищает память nonce только при явном тестовом флаге.

        Вызывает:
            RuntimeError: Вызов сделан без FINANCIAL_AI_ALLOW_TEST_BRIDGES.
        """
        if os.getenv("FINANCIAL_AI_ALLOW_TEST_BRIDGES", "").lower() not in ("1", "true", "yes"):
            raise RuntimeError("Очистка nonce запрещена без FINANCIAL_AI_ALLOW_TEST_BRIDGES")
        with self._lock:
            self._memory_cache.clear()


class EnclaveKeyManager:
    """
    Менеджер открытого ключа Аппаратного Анклава (Enclave_PublicKey).
    В строгом соответствии с моделью Zero-Trust (SEC-13), генерация случайных
    ключей в оперативной памяти запрещена. Ключи загружаются из настроенных путей/переменных;
    при их отсутствии выбрасывается RuntimeError.
    """

    def __init__(
        self,
        public_key_pem: str | None = None,
        private_key_pem: str | None = None,
        load_private_key: bool = True,
    ):
        self._public_key_pem = public_key_pem or os.getenv("ENCLAVE_PUBLIC_KEY_PEM")
        self._private_key_pem = private_key_pem if load_private_key else None
        if load_private_key and not self._private_key_pem:
            self._private_key_pem = os.getenv("ENCLAVE_PRIVATE_KEY_PEM")
        self._private_key = None

        if not self._public_key_pem:
            pub_paths = [
                os.getenv("ENCLAVE_PUBLIC_KEY_PATH", ""),
                os.getenv("ENCLAVE_KEY_PATH", ""),
                "/certs/enclave.pub",
                "/certs/enclave_public.pem",
            ]
            for p in pub_paths:
                if p and os.path.isfile(p):
                    try:
                        with open(p, "r", encoding="utf-8") as f:
                            self._public_key_pem = f.read()
                            break
                    except Exception:
                        pass

        if not self._public_key_pem:
            raise RuntimeError(
                "Публичный ключ анклава не найден (ENCLAVE_PUBLIC_KEY_PEM / ENCLAVE_PUBLIC_KEY_PATH). "
                "Генерация случайных ключей в оперативной памяти запрещена моделью Zero-Trust."
            )

        if load_private_key and not self._private_key_pem:
            priv_paths = [
                os.getenv("ENCLAVE_PRIVATE_KEY_PATH", ""),
                "/certs/enclave.key",
                "/certs/enclave_private.pem",
            ]
            for p in priv_paths:
                if p and os.path.isfile(p):
                    try:
                        with open(p, "r", encoding="utf-8") as f:
                            self._private_key_pem = f.read()
                            break
                    except Exception:
                        pass

        if load_private_key and self._private_key_pem:
            try:
                self._private_key = serialization.load_pem_private_key(
                    self._private_key_pem.encode("utf-8"),
                    password=None,
                    backend=default_backend(),
                )
            except Exception:
                pass

    def get_public_key_pem(self) -> str:
        return self._public_key_pem

    def get_private_key(self) -> rsa.RSAPrivateKey | None:
        return self._private_key

    def get_private_key_pem(self) -> str | None:
        if self._private_key:
            return self._private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ).decode("utf-8")
        return self._private_key_pem

    def load_public_key(self):
        return serialization.load_pem_public_key(
            self._public_key_pem.encode("utf-8"),
            backend=default_backend(),
        )


class EnclaveVerifier:
    """
    Криптографический верификатор запросов от Аппаратного Анклава (Блок 5 схемы arch.txt):
    1. Проверяет свежесть временной метки (Timestamp Skew).
    2. Проверяет одноразовый nonce на Replay Attack.
    3. Проверяет цифровую подпись Анклава по сохраненному Enclave_PublicKey.
    """

    def __init__(
        self,
        key_manager: EnclaveKeyManager | None = None,
        nonce_store: NonceStore | None = None,
        max_time_skew_seconds: int = 300,
    ):
        self.key_manager = key_manager or EnclaveKeyManager(load_private_key=False)
        self.nonce_store = nonce_store or NonceStore()
        self.max_time_skew_seconds = max_time_skew_seconds

    @property
    def nonce_cache(self) -> NonceStore:
        """Алиас для обратной совместимости с вызовами в модулях симуляций."""
        return self.nonce_store

    @staticmethod
    def compute_payload_digest(
        method: str,
        path: str,
        timestamp: str | float,
        nonce: str,
        body_bytes: bytes,
    ) -> bytes:
        """
        Формирует канонический хэш запроса для цифровой подписи Анклава:
        SHA256(METHOD:PATH:TIMESTAMP:NONCE:SHA256(BODY))
        """
        body_sha256 = hashlib.sha256(body_bytes).hexdigest()
        canonical_str = f"{method.upper()}:{path}:{timestamp}:{nonce}:{body_sha256}"
        return canonical_str.encode("utf-8")

    def verify_request(
        self,
        method: str,
        path: str,
        timestamp_val: str | float,
        nonce: str,
        body_bytes: bytes,
        signature_b64: str,
    ) -> tuple[bool, str]:
        """
        Выполняет полную криптографическую валидацию входящего запроса от Анклава.
        """
        # 1. Проверка временной метки (Timestamp Skew)
        try:
            ts_float = float(timestamp_val)
        except (ValueError, TypeError):
            return False, "Неверный формат временной метки X-Timestamp"
        if not math.isfinite(ts_float):
            return False, "Неверный формат временной метки X-Timestamp"

        now = time.time()
        # Защита от запросов из далекого прошлого или далекого будущего
        if (now - ts_float) > self.max_time_skew_seconds:
            return (
                False,
                f"Запрос устарел (превышен допустимый интервал {self.max_time_skew_seconds} с)",
            )
        if (ts_float - now) > 60:
            return False, "Временная метка запроса указывает на будущее время (> 60 с)"

        # 2. Проверка уникальности nonce (Replay Attack: TTL >= всей ширине окна прошлое+будущее)
        nonce_ttl = max(self.nonce_store.default_ttl, self.max_time_skew_seconds + 61)
        if not self.nonce_store.record_nonce_if_new(nonce, ttl=nonce_ttl):
            return (
                False,
                f"Обнаружена повторная атака (Replay Attack): nonce '{nonce}' уже был использован",
            )

        # 3. Верификация цифровой подписи Анклава
        try:
            signature_bytes = base64.b64decode(signature_b64.encode("ascii"))
        except Exception:
            self.nonce_store.discard_nonce(nonce)
            return False, "Неверный base64 формат цифровой подписи X-Enclave-Signature"

        body_sha256 = hashlib.sha256(body_bytes).hexdigest()
        ts_str = str(int(float(timestamp_val)))
        canonical_candidates = [
            self.compute_payload_digest(
                method=method,
                path=path,
                timestamp=timestamp_val,
                nonce=nonce,
                body_bytes=body_bytes,
            ),
            f"{method.upper()}\n{path}\n{ts_str}\n{nonce}\n{body_sha256}".encode("utf-8"),
            f"{method.upper()}\n{path}\n{timestamp_val}\n{nonce}\n{body_sha256}".encode("utf-8"),
        ]

        try:
            public_key = self.key_manager.load_public_key()

            for canonical_data in canonical_candidates:
                try:
                    if isinstance(public_key, rsa.RSAPublicKey):
                        # Проверяет подпись RSA-PSS, а при несовпадении — PKCS1v15.
                        try:
                            public_key.verify(
                                signature_bytes,
                                canonical_data,
                                padding.PSS(
                                    mgf=padding.MGF1(hashes.SHA256()),
                                    salt_length=padding.PSS.MAX_LENGTH,
                                ),
                                hashes.SHA256(),
                            )
                            return True, "Подпись анклава (RSA-PSS) валидна"
                        except InvalidSignature:
                            public_key.verify(
                                signature_bytes,
                                canonical_data,
                                padding.PKCS1v15(),
                                hashes.SHA256(),
                            )
                            return True, "Подпись анклава (RSA-PKCS1v15) валидна"

                    elif isinstance(public_key, ec.EllipticCurvePublicKey):
                        public_key.verify(
                            signature_bytes,
                            canonical_data,
                            ec.ECDSA(hashes.SHA256()),
                        )
                        return True, "Подпись анклава (ECDSA) валидна"

                    elif isinstance(public_key, ed25519.Ed25519PublicKey):
                        public_key.verify(signature_bytes, canonical_data)
                        return True, "Подпись анклава (Ed25519) валидна"

                    else:
                        return (
                            False,
                            f"Неподдерживаемый тип публичного ключа анклава: {type(public_key)}",
                        )
                except InvalidSignature:
                    continue

            self.nonce_store.discard_nonce(nonce)
            return False, "Цифровая подпись Анклава недействительна (Invalid Signature)"
        except Exception as e:
            self.nonce_store.discard_nonce(nonce)
            return False, f"Ошибка проверки подписи: {e}"


# Синглтон верификатора
_ENCLAVE_VERIFIER_INSTANCE: EnclaveVerifier | None = None


def get_enclave_verifier() -> EnclaveVerifier:
    global _ENCLAVE_VERIFIER_INSTANCE
    if _ENCLAVE_VERIFIER_INSTANCE is None:
        _ENCLAVE_VERIFIER_INSTANCE = EnclaveVerifier()
    return _ENCLAVE_VERIFIER_INSTANCE


def reset_enclave_verifier_for_tests() -> None:
    """Сбрасывает синглтон верификатора анклава только при явном тестовом флаге.

    Вызывает:
        RuntimeError: Вызов сделан без FINANCIAL_AI_ALLOW_TEST_BRIDGES.
    """
    global _ENCLAVE_VERIFIER_INSTANCE
    if os.getenv("FINANCIAL_AI_ALLOW_TEST_BRIDGES", "").lower() not in ("1", "true", "yes"):
        raise RuntimeError("Сброс верификатора анклава запрещён без FINANCIAL_AI_ALLOW_TEST_BRIDGES")
    _ENCLAVE_VERIFIER_INSTANCE = None
