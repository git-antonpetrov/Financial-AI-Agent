import base64
import math
import os
import re
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from src.simulations.core.crypto.enclave_verifier import NonceStore
from src.simulations.smart_contracts.oracle_policy import contract_event_name, contract_oracle_name

_SIGNED_TOKEN = re.compile(r"[A-Za-z0-9_.-]{1,256}")


class OracleKeyManager:
    """
    Менеджер ключей доверенного оракула внешних событий смарт-контрактов.
    В строгом соответствии с моделью Zero-Trust (SEC-13), генерация случайных
    ключей в оперативной памяти запрещена. Ключи загружаются из настроенных путей/переменных;
    при их отсутствии выбрасывается RuntimeError.
    """

    def __init__(
        self,
        public_key_pem: str | None = None,
        private_key_pem: str | None = None,
    ):
        self._public_key_pem = public_key_pem or os.getenv("ORACLE_PUBLIC_KEY_PEM")
        self._private_key_pem = private_key_pem or os.getenv("ORACLE_PRIVATE_KEY_PEM")
        self._private_key = None

        if not self._public_key_pem:
            pub_paths = [
                os.getenv("ORACLE_PUBLIC_KEY_PATH", ""),
                os.getenv("ORACLE_KEY_PATH", ""),
                "/certs/oracle.pub",
                "/certs/oracle_public.pem",
                "/certs/oracle.crt",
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
                "Публичный ключ оракула не найден (ORACLE_PUBLIC_KEY_PEM / ORACLE_PUBLIC_KEY_PATH). "
                "Генерация случайных ключей в оперативной памяти запрещена моделью Zero-Trust."
            )

        if not self._private_key_pem:
            priv_paths = [
                os.getenv("ORACLE_PRIVATE_KEY_PATH", ""),
                "/certs/oracle.key",
                "/certs/oracle_private.pem",
            ]
            for p in priv_paths:
                if p and os.path.isfile(p):
                    try:
                        with open(p, "r", encoding="utf-8") as f:
                            self._private_key_pem = f.read()
                            break
                    except Exception:
                        pass

        if self._private_key_pem:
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

    def load_public_key(self) -> rsa.RSAPublicKey:
        return serialization.load_pem_public_key(
            self._public_key_pem.encode("utf-8"),
            backend=default_backend(),
        )


class OracleVerifier:
    """
    Проверяет цифровую подпись оракула при обновлении внешних условий смарт-контрактов
    с защитой от атак повторного воспроизведения (Replay Attacks) через NonceStore и Timestamp (SEC-14).
    """

    def __init__(
        self,
        key_manager: OracleKeyManager | None = None,
        nonce_store: NonceStore | None = None,
        max_drift_seconds: int = 300,
    ) -> None:
        """Настраивает ключ и выделенный журнал nonce для подписей оракула."""
        self.key_manager = key_manager or OracleKeyManager()
        self.nonce_store = nonce_store if nonce_store is not None else NonceStore(namespace="oracle")
        self.max_drift_seconds = max_drift_seconds

    @staticmethod
    def get_canonical_payload(
        contract_id: str,
        status: str,
        oracle_name: str | None,
        nonce: str | None = None,
        timestamp: float | str | None = None,
        event_type: str | None = None,
    ) -> bytes:
        """Формирует канонический набор байтов обновления условия или события оракула.

        Аргументы:
            contract_id: Идентификатор смарт-контракта.
            status: Статус условия или события.
            oracle_name: Имя источника события.
            nonce: Одноразовый маркер запроса.
            timestamp: Временная метка Unix.
            event_type: Тип конкретного события или None для legacy-подписи.

        Возвращает:
            Байтовое представление канонической строки в UTF-8.

        Вызывает:
            ValueError: Поле подписи нельзя однозначно представить в канонической строке.
        """
        if _SIGNED_TOKEN.fullmatch(contract_id) is None or status not in ("fulfilled", "failed"):
            raise ValueError("Некорректный идентификатор или статус события оракула")
        name = contract_oracle_name(oracle_name)
        event_part = f":event={contract_event_name(event_type)}" if event_type is not None else ""
        if nonce is not None or timestamp is not None:
            ts_val = float(timestamp) if timestamp is not None else None
            if ts_val is not None and not math.isfinite(ts_val):
                raise ValueError("Некорректная метка времени оракула")
            ts_str = str(int(ts_val)) if ts_val is not None else ""
            nonce_str = str(nonce) if nonce is not None else ""
            if nonce is not None and _SIGNED_TOKEN.fullmatch(nonce_str) is None:
                raise ValueError("Некорректный nonce оракула")
            payload = (
                f"oracle_update:contract={contract_id}:status={status}:oracle={name}"
                f"{event_part}:ts={ts_str}:nonce={nonce_str}"
            )
            return payload.encode()
        return f"oracle_update:contract={contract_id}:status={status}:oracle={name}{event_part}".encode()

    def sign_condition(
        self,
        contract_id: str,
        status: str,
        oracle_name: str | None = None,
        private_key: rsa.RSAPrivateKey | None = None,
        nonce: str | None = None,
        timestamp: float | str | None = None,
        event_type: str | None = None,
    ) -> str:
        """Создаёт цифровую подпись оракула для условия или события контракта.

        Аргументы:
            contract_id: Идентификатор смарт-контракта.
            status: Статус условия или события.
            oracle_name: Имя источника события.
            private_key: Закрытый ключ подписи, если отличается от настроенного.
            nonce: Одноразовый маркер запроса.
            timestamp: Временная метка Unix.
            event_type: Тип события или None для совместимости со старой подписью.

        Возвращает:
            Подпись RSA-PSS в кодировке Base64.

        Вызывает:
            RuntimeError: Закрытый ключ оракула недоступен.
            ValueError: Передан пустой event_type.
        """
        key = private_key or self.key_manager.get_private_key()
        if not key:
            raise RuntimeError("Приватный ключ оракула недоступен для создания подписи")

        payload = self.get_canonical_payload(
            contract_id,
            status,
            oracle_name,
            nonce=nonce,
            timestamp=timestamp,
            event_type=event_type,
        )
        signature = key.sign(
            payload,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return base64.b64encode(signature).decode("ascii")

    def verify_condition_signature(
        self,
        contract_id: str,
        status: str,
        oracle_name: str | None,
        signature_b64: str,
        nonce: str | None = None,
        timestamp: float | str | None = None,
        event_type: str | None = None,
    ) -> tuple[bool, str]:
        """Проверяет подпись оракула с защитой от повтора и привязкой к event_type.

        Аргументы:
            contract_id: Идентификатор смарт-контракта.
            status: Заявленный статус условия или события.
            oracle_name: Имя источника события.
            signature_b64: Подпись в Base64.
            nonce: Одноразовый маркер запроса.
            timestamp: Временная метка Unix.
            event_type: Тип события или None для legacy-режима.

        Возвращает:
            Кортеж из признака валидности подписи и текстового пояснения.
        """
        if not signature_b64 or not signature_b64.strip():
            return False, "Подпись оракула отсутствует"

        if timestamp is None or nonce is None:
            return False, "Для верификации подписи оракула обязательны параметры timestamp и nonce (SEC-14)"
        try:
            ts_val = float(timestamp)
        except (OverflowError, ValueError, TypeError):
            return False, "Некорректный формат метки времени timestamp"
        if not math.isfinite(ts_val):
            return False, "Некорректный формат метки времени timestamp"
        drift = abs(time.time() - int(ts_val))
        if drift > self.max_drift_seconds:
            return False, f"Метка времени оракула устарела (дрейф {drift:.1f}с > {self.max_drift_seconds}с)"
        try:
            sig_bytes = base64.b64decode(signature_b64.strip(), validate=True)
        except ValueError:
            return False, "Неверный base64 формат подписи оракула"

        try:
            payload = self.get_canonical_payload(
                contract_id,
                status,
                oracle_name,
                nonce=nonce,
                timestamp=ts_val,
                event_type=event_type,
            )
        except ValueError as exc:
            return False, str(exc)
        try:
            public_key = self.key_manager.load_public_key()
            public_key.verify(
                sig_bytes,
                payload,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
        except InvalidSignature:
            return False, "Цифровая подпись оракула недействительна"
        except (TypeError, ValueError):
            return False, "Ошибка проверки подписи оракула"
        if not self.nonce_store.record_nonce_if_new(nonce, ttl=2 * self.max_drift_seconds + 1):
            return False, "Обнаружена Replay-атака: nonce оракула уже был использован"
        return True, "Подпись оракула валидна"


# Синглтон оракула
_ORACLE_VERIFIER_INSTANCE: OracleVerifier | None = None


def get_oracle_verifier() -> OracleVerifier:
    global _ORACLE_VERIFIER_INSTANCE
    if _ORACLE_VERIFIER_INSTANCE is None:
        _ORACLE_VERIFIER_INSTANCE = OracleVerifier()
    return _ORACLE_VERIFIER_INSTANCE


def reset_oracle_verifier_for_tests() -> None:
    """Сбрасывает синглтон верификатора оракула только при явном тестовом флаге.

    Вызывает:
        RuntimeError: Вызов сделан без FINANCIAL_AI_ALLOW_TEST_BRIDGES.
    """
    global _ORACLE_VERIFIER_INSTANCE
    if os.getenv("FINANCIAL_AI_ALLOW_TEST_BRIDGES", "").lower() not in ("1", "true", "yes"):
        raise RuntimeError("Сброс верификатора оракула запрещён без FINANCIAL_AI_ALLOW_TEST_BRIDGES")
    _ORACLE_VERIFIER_INSTANCE = None
