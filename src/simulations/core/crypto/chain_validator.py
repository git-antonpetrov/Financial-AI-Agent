"""
Валидатор цепочки доверия X.509 и цифровых подписей (Zero-Trust Chain Validator).
Обеспечивает сквозную проверку сертификатов сервисов против Root CA,
валидацию срока действия, базовых ограничений и криптографических подписей RSA-PSS / PKCS#1 v1.5.
"""

import base64
import datetime
import hashlib
import math
import os
import time
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from src.simulations.core.crypto.bank_ca import get_bank_ca
from src.simulations.core.utils.console_logger import log_warning


def _load_binary_certificate(cert_bytes: bytes) -> x509.Certificate:
    """Разбирает PEM или DER, сохраняя исходные байты двоичной подписи."""
    try:
        return x509.load_der_x509_certificate(cert_bytes, default_backend())
    except ValueError:
        if b"BEGIN CERTIFICATE" in cert_bytes:
            return x509.load_pem_x509_certificate(cert_bytes.strip(), default_backend())
        raise


class X509ChainValidator:
    """
    Валидатор цепочки сертификатов X.509 и цифровых подписей для симуляций.
    Проверяет принадлежность сертификатов к единому Zero-Trust корню доверия (Root CA).
    """

    def __init__(
        self,
        root_ca_cert: x509.Certificate | str | Path | None = None,
        crl_pem: str | None = None,
        max_drift_seconds: int = 300,
        ca_cert_path: str | Path | None = None,
        crl_path: str | Path | None = None,
    ):
        self.max_drift_seconds = max_drift_seconds
        self.root_ca_cert = self._resolve_root_ca(root_ca_cert or ca_cert_path)
        self.crl_pem = crl_pem if crl_pem is not None else self._read_crl_pem(crl_path, ca_cert_path)

    def _read_crl_pem(
        self,
        crl_path: str | Path | None,
        ca_cert_path: str | Path | None,
    ) -> str | None:
        """Читает PEM списка отзыва рядом с корневым сертификатом или по явному пути.

        Аргументы:
            crl_path: Явный путь к ``ca.crl``.
            ca_cert_path: Путь к ``ca.crt``. Рядом с ним ищется ``ca.crl``.

        Возвращает:
            Текст PEM или ``None``, если файл списка не найден.
        """
        candidates: list[Path] = []
        if crl_path:
            candidates.append(Path(crl_path))
        env_path = os.getenv("CRL_PATH", "").strip()
        if env_path:
            candidates.append(Path(env_path))
        if ca_cert_path:
            certificate_path = Path(ca_cert_path)
            if certificate_path.is_file():
                candidates.append(certificate_path.parent / "ca.crl")
        for candidate in candidates:
            if candidate.is_file():
                return candidate.read_text(encoding="utf-8")
        return None

    def _resolve_root_ca(self, cert_or_pem: x509.Certificate | str | Path | None) -> x509.Certificate | None:
        """Разрешает сертификат Root CA из переданного аргумента, файлов или синглтона банка."""
        if isinstance(cert_or_pem, x509.Certificate):
            return cert_or_pem

        if isinstance(cert_or_pem, str) and "BEGIN CERTIFICATE" in cert_or_pem:
            try:
                return x509.load_pem_x509_certificate(cert_or_pem.encode("utf-8"), default_backend())
            except Exception:
                pass

        if isinstance(cert_or_pem, (str, Path)):
            cert_str = str(cert_or_pem).strip()
            if len(cert_str) < 1024 and "\n" not in cert_str:
                try:
                    p = Path(cert_or_pem)
                    if p.exists() and p.is_file():
                        return x509.load_pem_x509_certificate(p.read_bytes(), default_backend())
                except (OSError, ValueError):
                    pass

        # Поиск ca.crt на диске (в контейнере или по переменной окружения)
        ca_paths = [
            os.getenv("ROOT_CA_CERT_PATH", ""),
            "/certs/ca.crt",
        ]
        for p in ca_paths:
            if p and len(p) < 1024 and "\n" not in p:
                try:
                    if Path(p).exists() and Path(p).is_file():
                        return x509.load_pem_x509_certificate(Path(p).read_bytes(), default_backend())
                except (OSError, ValueError):
                    pass

        # Использование Root CA из Bank CA
        try:
            bank_ca = get_bank_ca()
            if bank_ca and bank_ca.ca_cert:
                return bank_ca.ca_cert
        except Exception:
            pass

        return None

    def parse_certificate(
        self,
        cert_input: x509.Certificate | str | bytes | Path,
        *,
        allow_path: bool = True,
    ) -> x509.Certificate | None:
        """Разбирает сертификат X.509 из объекта, файла, PEM, DER или Base64-строки.

        Аргументы:
            cert_input: Объект сертификата, путь к файлу, PEM-строка, байты DER либо
                Base64-кодированное представление DER или PEM (например, из HTTP-заголовка).
            allow_path: Разрешать ли чтение локального файла, если передан ``Path`` или строка пути.
                Для данных из HTTP-заголовков должно передаваться ``False``.

        Возвращает:
            Объект ``x509.Certificate`` или ``None``, если данные не удаётся распознать.
        """
        if isinstance(cert_input, x509.Certificate):
            return cert_input

        try:
            # 1. Если это PEM-строка с заголовком.
            if isinstance(cert_input, str) and "BEGIN CERTIFICATE" in cert_input:
                return x509.load_pem_x509_certificate(cert_input.strip().encode("utf-8"), default_backend())

            # 2. Если это байты (PEM, raw DER или Base64 от DER/PEM).
            if isinstance(cert_input, (bytes, bytearray)):
                cert_bytes = bytes(cert_input)
                if not cert_bytes:
                    return None
                try:
                    return _load_binary_certificate(cert_bytes)
                except ValueError:
                    encoded = cert_bytes.strip()
                    if not encoded:
                        return None
                    return _load_binary_certificate(base64.b64decode(encoded, validate=True))

            # 3. Если передан Path: читаем только при allow_path=True и с ограничением размера файла.
            if isinstance(cert_input, Path):
                if not allow_path:
                    return None
                if cert_input.is_file() and cert_input.stat().st_size <= 65536:
                    return _load_binary_certificate(cert_input.read_bytes())
                return None

            # 4. Если передана строка: сначала Base64 (DER или PEM), затем путь к файлу при allow_path=True.
            if isinstance(cert_input, str):
                cert_str = cert_input.strip()
                if not cert_str:
                    return None
                try:
                    decoded_str = base64.b64decode(cert_str.encode("ascii"), validate=True)
                    return _load_binary_certificate(decoded_str)
                except (UnicodeEncodeError, ValueError):
                    pass

                if allow_path and len(cert_str) < 1024 and "\n" not in cert_str:
                    p = Path(cert_str)
                    if p.is_file() and p.stat().st_size <= 65536:
                        return _load_binary_certificate(p.read_bytes())
                return None

        except Exception as e:
            log_warning("ChainValidator", f"Ошибка парсинга X.509 сертификата: {e}")
            return None

        return None

    def validate_certificate_lifetime(
        self, cert: x509.Certificate, at_time: datetime.datetime | None = None
    ) -> tuple[bool, str]:
        """Проверяет срок действия сертификата (NotBefore <= check_time <= NotAfter)."""
        check_time = at_time or datetime.datetime.now(datetime.UTC)
        if check_time < cert.not_valid_before_utc:
            return (
                False,
                f"Сертификат еще не вступил в силу (NotBefore: {cert.not_valid_before_utc})",
            )
        if check_time > cert.not_valid_after_utc:
            return (
                False,
                f"Срок действия сертификата истек (NotAfter: {cert.not_valid_after_utc})",
            )
        return True, "Сертификат действителен по времени"

    def validate_certificate_chain(
        self,
        leaf_cert_input: x509.Certificate | str | bytes,
        issuer_ca_input: x509.Certificate | str | bytes | None = None,
        is_ca: bool = False,
    ) -> tuple[bool, str]:
        """
        Проверяет подлинность сертификата leaf_cert по отношению к доверенному Root CA / Issuer CA:
        1. Проверяет срок действия leaf_cert и issuer_ca;
        2. Проверяет совпадение Subject CA и Issuer leaf;
        3. Проверяет расширения BasicConstraints, KeyUsage и path_length;
        4. Криптографически проверяет цифровую подпись сертификата открытым ключом CA.
        """
        leaf_cert = self.parse_certificate(leaf_cert_input)
        if leaf_cert is None:
            return False, "Не удалось распарсить проверяемый сертификат (leaf_cert)"

        issuer_ca = self.parse_certificate(issuer_ca_input) if issuer_ca_input else self.root_ca_cert
        if issuer_ca is None:
            return False, "Доверенный корневой сертификат (Root CA) не настроен"

        # 1. Проверка срока действия проверяетого сертификата и сертификата эмитента
        is_valid_time, time_msg = self.validate_certificate_lifetime(leaf_cert)
        if not is_valid_time:
            return False, time_msg

        is_ca_valid_time, ca_time_msg = self.validate_certificate_lifetime(issuer_ca)
        if not is_ca_valid_time:
            return False, f"Сертификат эмитента недействителен по времени: {ca_time_msg}"

        # 2. Проверка соответствия субъекта издателя
        if leaf_cert.issuer != issuer_ca.subject:
            return False, (
                f"Несоответствие цепочки доверия: эмитент сертификата ({leaf_cert.issuer.rfc4514_string()}) "
                f"не совпадает с доверенным CA ({issuer_ca.subject.rfc4514_string()})"
            )

        # 3. Проверка расширений X.509 BasicConstraints и KeyUsage для издателя (CA)
        try:
            ca_bc = issuer_ca.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS).value
            if not getattr(ca_bc, "ca", False):
                return False, "Сертификат издателя не является удостоверяющим центром (BasicConstraints: CA=False)"
        except x509.ExtensionNotFound:
            return False, "Сертификат издателя не содержит обязательного расширения BasicConstraints"

        try:
            ca_ku = issuer_ca.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE).value
            if not getattr(ca_ku, "key_cert_sign", False):
                return False, (
                    "Сертификат издателя не имеет полномочий подписи "
                    "сертификатов (KeyUsage: key_cert_sign=False)"
                )
        except x509.ExtensionNotFound:
            if is_ca:
                return False, "Сертификат издателя не содержит обязательного расширения KeyUsage (key_cert_sign)"

        # 4. Проверка статуса CA для проверяетого сертификата (Leaf vs Intermediate CA)
        try:
            leaf_bc = leaf_cert.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS).value
            has_ca_flag = bool(getattr(leaf_bc, "ca", False))
            if is_ca:
                if not has_ca_flag:
                    return (
                        False,
                        "Промежуточный сертификат должен иметь статус центра сертификации (BasicConstraints: CA=True)",
                    )
            else:
                if has_ca_flag:
                    return (
                        False,
                        "Сертификат конечного узла не может иметь статус центра сертификации (CA=True запрещен)",
                    )
        except x509.ExtensionNotFound:
            if is_ca:
                return False, "Промежуточный сертификат CA обязан содержать расширение BasicConstraints: CA=True"

        # 4.1 Проверка KeyUsage для проверяетого сертификата
        try:
            leaf_ku = leaf_cert.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE).value
            if is_ca:
                if not getattr(leaf_ku, "key_cert_sign", False):
                    return (
                        False,
                        "Промежуточный центр сертификации обязан иметь право подписи сертификатов (key_cert_sign=True)",
                    )
            else:
                if not getattr(leaf_ku, "digital_signature", False):
                    return (
                        False,
                        "Сертификат конечного узла должен обладать "
                        "полномочием цифровой подписи (digital_signature=True)",
                    )
                if getattr(leaf_ku, "key_cert_sign", False):
                    return (
                        False,
                        (
                            "Сертификат конечного узла не может обладать полномочиями "
                            "подписи сертификатов (key_cert_sign=True запрещен)"
                        ),
                    )
        except x509.ExtensionNotFound:
            if is_ca:
                return False, "Промежуточный сертификат CA обязан содержать расширение KeyUsage (key_cert_sign)"

        # 4.2 Проверка ограничения path_length эмитента при валидации промежуточного CA (RFC 5280)
        if is_ca:
            ca_path_len = getattr(ca_bc, "path_length", None)
            if ca_path_len is not None and ca_path_len < 1:
                return False, "Сертификат эмитента исчерпал лимит вложенности центров сертификации (path_length < 1)"

        # 5. Промежуточный издатель без списка отзыва не принимается.
        if issuer_ca_input is not None and not self.crl_pem:
            return False, "Список отзыва отсутствует, промежуточный издатель не принимается"
        if self.crl_pem:
            try:
                crl_obj = x509.load_pem_x509_crl(self.crl_pem.encode("utf-8"), default_backend())
                crl_authority = self.root_ca_cert or issuer_ca
                if not crl_obj.is_signature_valid(crl_authority.public_key()):
                    return False, "Подпись списка отзыва не совпадает с корневым сертификатом"
                if crl_obj.get_revoked_certificate_by_serial_number(leaf_cert.serial_number):
                    return False, f"Сертификат с серийным номером {leaf_cert.serial_number} отозван (CRL)"
            except Exception as e:
                return False, f"Ошибка проверки CRL: {e}"

        # 6. Криптографическая проверка подписи открытым ключом CA
        try:
            ca_pub_key = issuer_ca.public_key()
            if isinstance(ca_pub_key, rsa.RSAPublicKey):
                ca_pub_key.verify(
                    leaf_cert.signature,
                    leaf_cert.tbs_certificate_bytes,
                    padding.PKCS1v15(),
                    leaf_cert.signature_hash_algorithm,
                )
                return True, "Цепочка сертификатов успешно верифицирована Root CA"
            elif isinstance(ca_pub_key, ec.EllipticCurvePublicKey):
                ca_pub_key.verify(
                    leaf_cert.signature,
                    leaf_cert.tbs_certificate_bytes,
                    ec.ECDSA(leaf_cert.signature_hash_algorithm),
                )
                return (
                    True,
                    "Цепочка сертификатов (ECDSA) успешно верифицирована Root CA",
                )
            else:
                return False, f"Неподдерживаемый тип ключа Root CA: {type(ca_pub_key)}"
        except InvalidSignature:
            return (
                False,
                "Недействительная цифровая подпись сертификата (подписан другим ключом)",
            )
        except Exception as e:
            return False, f"Ошибка проверки подписи сертификата: {e}"

    def verify_signature(
        self,
        payload_bytes: bytes,
        signature_b64: str,
        leaf_cert_input: x509.Certificate | str | bytes,
        algorithm: str = "RSA-PSS",
        verify_chain: bool = True,
    ) -> tuple[bool, str]:
        """
        Верифицирует цифровую подпись данных с валидацией сертификата:
        1. Валидирует цепочку leaf_cert против Root CA (если verify_chain=True);
        2. Извлекает открытый ключ из leaf_cert;
        3. Проверяет подпись RSA-PSS (с fallback на PKCS#1 v1.5 / ECDSA).
        """
        leaf_cert = self.parse_certificate(leaf_cert_input)
        if leaf_cert is None:
            return False, "Не удалось распарсить сертификат для проверки подписи"

        if verify_chain:
            is_chain_valid, chain_err = self.validate_certificate_chain(leaf_cert)
            if not is_chain_valid:
                return False, f"Сбой проверки сертификата: {chain_err}"

        try:
            raw_sig = base64.b64decode(signature_b64.strip())
            pub_key = leaf_cert.public_key()

            if isinstance(pub_key, rsa.RSAPublicKey):
                # 1. Попытка RSA-PSS (Max Salt)
                try:
                    pub_key.verify(
                        raw_sig,
                        payload_bytes,
                        padding.PSS(
                            mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.MAX_LENGTH,
                        ),
                        hashes.SHA256(),
                    )
                    return True, "Цифровая подпись RSA-PSS успешно верифицирована"
                except InvalidSignature:
                    pass

                # 2. Попытка RSA-PSS (Digest Salt)
                try:
                    pub_key.verify(
                        raw_sig,
                        payload_bytes,
                        padding.PSS(
                            mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.DIGEST_LENGTH,
                        ),
                        hashes.SHA256(),
                    )
                    return True, "Цифровая подпись RSA-PSS успешно верифицирована"
                except InvalidSignature:
                    pass

                # 3. Попытка RSA PKCS#1 v1.5 (для совместимости)
                try:
                    pub_key.verify(
                        raw_sig,
                        payload_bytes,
                        padding.PKCS1v15(),
                        hashes.SHA256(),
                    )
                    return True, "Цифровая подпись RSA-PKCS1v15 успешно верифицирована"
                except InvalidSignature:
                    pass

                return False, "Недействительная цифровая подпись полезной нагрузки"

            elif isinstance(pub_key, ec.EllipticCurvePublicKey):
                pub_key.verify(raw_sig, payload_bytes, ec.ECDSA(hashes.SHA256()))
                return True, "Цифровая подпись ECDSA успешно верифицирована"

            return False, f"Неподдерживаемый алгоритм открытого ключа: {type(pub_key)}"
        except InvalidSignature:
            return (
                False,
                "Недействительная цифровая подпись полезной нагрузки (InvalidSignature)",
            )
        except Exception as e:
            return False, f"Сбой проверки подписи: {e}"

    def compute_canonical_digest(
        self,
        timestamp: float | str,
        nonce: str,
        body_bytes: bytes,
        method: str | None = None,
        path: str | None = None,
    ) -> bytes:
        """
        Формирует каноническую строку для цифровой подписи запроса.
        Поддерживает расширенный формат с method/path, а также стандартный Timestamp\\nNonce\\nSHA256(Body).
        """
        body_hash = hashlib.sha256(body_bytes).hexdigest()
        ts_str = str(int(float(timestamp)))
        if method and path:
            canonical = f"{method.upper()}\n{path}\n{ts_str}\n{nonce}\n{body_hash}"
        else:
            canonical = f"{ts_str}\n{nonce}\n{body_hash}"
        return canonical.encode("utf-8")

    def verify_request(
        self,
        timestamp_val: float | str,
        nonce: str,
        body_bytes: bytes,
        signature_b64: str,
        leaf_cert_pem: str,
        method: str | None = None,
        path: str | None = None,
    ) -> tuple[bool, str]:
        """
        Комплексная валидация защищенного запроса:
        - Проверка окна дрейфа времени (Timestamp);
        - Проверка подписи по канонической строке и сертификату.
        """
        now = time.time()
        try:
            req_ts = float(timestamp_val)
        except (ValueError, TypeError):
            return False, "Некорректный формат метки времени"
        if not math.isfinite(req_ts):
            return False, "Некорректный формат метки времени"

        drift = abs(now - req_ts)
        if drift > self.max_drift_seconds:
            return (
                False,
                f"Метка времени запроса устарела (дрейф {drift:.1f}с > {self.max_drift_seconds}с)",
            )

        canonical_data = self.compute_canonical_digest(
            timestamp=req_ts,
            nonce=nonce,
            body_bytes=body_bytes,
            method=method,
            path=path,
        )

        return self.verify_signature(
            payload_bytes=canonical_data,
            signature_b64=signature_b64,
            leaf_cert_input=leaf_cert_pem,
            verify_chain=True,
        )


_CHAIN_VALIDATOR_INSTANCE: X509ChainValidator | None = None


def get_chain_validator(
    root_ca_cert: x509.Certificate | str | None = None,
) -> X509ChainValidator:
    """Возвращает глобальный экземпляр X509ChainValidator."""
    global _CHAIN_VALIDATOR_INSTANCE
    if _CHAIN_VALIDATOR_INSTANCE is not None and root_ca_cert is None:
        return _CHAIN_VALIDATOR_INSTANCE

    instance = X509ChainValidator(root_ca_cert=root_ca_cert)
    if root_ca_cert is None:
        _CHAIN_VALIDATOR_INSTANCE = instance
    return instance


def reset_chain_validator_for_tests() -> X509ChainValidator:
    """Сбрасывает синглтон валидатора только при явном тестовом флаге.

    Вызывает:
        RuntimeError: Вызов сделан без FINANCIAL_AI_ALLOW_TEST_BRIDGES.

    Возвращает:
        Новый экземпляр валидатора.
    """
    global _CHAIN_VALIDATOR_INSTANCE
    if os.getenv("FINANCIAL_AI_ALLOW_TEST_BRIDGES", "").lower() not in ("1", "true", "yes"):
        raise RuntimeError("Сброс валидатора цепочки запрещён без FINANCIAL_AI_ALLOW_TEST_BRIDGES")
    _CHAIN_VALIDATOR_INSTANCE = X509ChainValidator()
    return _CHAIN_VALIDATOR_INSTANCE
