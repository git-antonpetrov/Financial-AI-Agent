"""Выполняет парсинг и валидацию цепочек сертификатов X.509 против доверенного Root CA."""

import base64
import hashlib
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException, status

from src.admin.servers.shared.security.mtls import extract_cn_from_subject, is_certificate_revoked_in_redis
from src.common.logging import log_warning


_trusted_root_ca_cache: Any | None = None


def parse_x509_certificate(cert_input: Any, allow_file_path: bool = False) -> Any | None:
    """Разбирает сертификат X.509 из объекта, PEM, Base64, байтов DER/PEM или пути к файлу.

    Аргументы:
        cert_input: Объект сертификата, строка PEM/Base64, байты DER/PEM или путь к файлу.
        allow_file_path: Разрешает чтение локального файла с диска только для доверенных путей CA.

    Возвращает:
        Объект ``x509.Certificate`` либо ``None`` при ошибке разбора.
    """
    if not cert_input:
        return None

    if isinstance(cert_input, x509.Certificate):
        return cert_input

    try:
        if isinstance(cert_input, (str, Path)):
            cert_str = str(cert_input).strip()
            if "%" in cert_str:
                import urllib.parse

                try:
                    unquoted = urllib.parse.unquote(cert_str)
                    if "BEGIN CERTIFICATE" in unquoted:
                        cert_str = unquoted
                except Exception:
                    pass
            if "BEGIN CERTIFICATE" in cert_str:
                return x509.load_pem_x509_certificate(cert_str.encode("utf-8"))

            # Проверка пути до разбора Base64 может вернуть ENAMETOOLONG для заголовка X-Cert.
            try:
                raw = base64.b64decode(cert_str)
                if b"BEGIN CERTIFICATE" in raw:
                    return x509.load_pem_x509_certificate(raw)
                return x509.load_der_x509_certificate(raw)
            except ValueError:
                pass

            if allow_file_path and len(cert_str) < 1024 and "\n" not in cert_str:
                path = Path(cert_str)
                if path.exists() and path.is_file():
                    content = path.read_bytes()
                    if b"BEGIN CERTIFICATE" in content:
                        return x509.load_pem_x509_certificate(content.strip())
                    return x509.load_der_x509_certificate(content)

        if isinstance(cert_input, (bytes, bytearray)):
            b = bytes(cert_input).strip()
            if b"BEGIN CERTIFICATE" in b:
                return x509.load_pem_x509_certificate(b)
            return x509.load_der_x509_certificate(b)
    except Exception as e:
        log_warning("X509Parser", f"Ошибка разбора сертификата X.509 ({type(e).__name__})")
        return None

    return None


def get_trusted_root_ca(custom_ca: Any | None = None) -> Any | None:
    """
    Разрешает доверенный корневой сертификат Root CA:
    1. Переданный аргумент custom_ca;
    2. Установленный в памяти Root CA (_trusted_root_ca_cache);
    3. Переменные окружения ROOT_CA_CERT_PATH, SSL_CERT_FILE, CA_CERT_PATH, REDIS_SSL_CA_CERTS;
    4. Стандартные пути файловой системы (/certs/ca.crt, /etc/caddy/certs/ca.crt, certs/ca.crt, и др.).
    """
    global _trusted_root_ca_cache
    if custom_ca is not None:
        parsed = parse_x509_certificate(custom_ca, allow_file_path=True)
        if parsed:
            return parsed

    if _trusted_root_ca_cache is not None:
        return _trusted_root_ca_cache

    env_vars = [
        "ROOT_CA_CERT_PATH",
        "SSL_CERT_FILE",
        "CA_CERT_PATH",
        "REDIS_SSL_CA_CERTS",
    ]
    for var in env_vars:
        val = os.getenv(var, "").strip()
        if val and os.path.exists(val):
            parsed = parse_x509_certificate(val, allow_file_path=True)
            if parsed:
                _trusted_root_ca_cache = parsed
                return parsed

    default_paths = [
        "/certs/ca.crt",
        "/etc/caddy/certs/ca.crt",
        "./certs/ca.crt",
        "certs/ca.crt",
    ]
    try:
        repo_ca = Path(__file__).resolve().parents[5] / "certs" / "ca.crt"
        default_paths.append(str(repo_ca))
    except Exception:
        pass

    for p in default_paths:
        if p and os.path.exists(p):
            parsed = parse_x509_certificate(p, allow_file_path=True)
            if parsed:
                _trusted_root_ca_cache = parsed
                return parsed

    return None


def verify_certificate_signature(cert: Any, issuer_public_key: Any) -> None:
    """
    Верифицирует цифровую подпись сертификата открытым ключом издателя (Root CA / Intermediate CA).
    Возбуждает исключение (InvalidSignature / ValueError / TypeError), если подпись неверна.
    """
    from cryptography.hazmat.primitives.asymmetric import ec, padding

    if isinstance(issuer_public_key, rsa.RSAPublicKey):
        issuer_public_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    elif isinstance(issuer_public_key, ec.EllipticCurvePublicKey):
        issuer_public_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            ec.ECDSA(cert.signature_hash_algorithm),
        )
    elif hasattr(issuer_public_key, "verify"):
        issuer_public_key.verify(cert.signature, cert.tbs_certificate_bytes, cert.signature_hash_algorithm)
    else:
        raise TypeError(f"Неподдерживаемый тип открытого ключа издателя: {type(issuer_public_key)}")


def validate_x509_certificate_chain(
    cert_input: Any,
    enclave_cert_input: Any | None = None,
    root_ca_input: Any | None = None,
    redis_conn=None,
    at_time: datetime | None = None,
) -> tuple[Any, Any]:
    """
    Серверная Zero-Trust валидация клиентского сертификата X.509:
    1. Парсинг сертификата leaf_cert и промежуточного enclave_cert;
    2. Проверка срока действия (NotBefore <= now <= NotAfter);
    3. Строгий запрет самоподписанных сертификатов (Subject == Issuer);
    4. Разрешение доверенного Root CA (при отсутствии -> 500 Internal Server Error);
    5. Проверка цепочки доверия (Root CA -> Leaf или Root CA -> Enclave -> Leaf);
    6. Проверка статуса отзыва в Redis (CRL: serial dec/hex, fingerprint, subject CN);
    7. Возврат кортежа (leaf_cert, pub_key).

    При нарушении правил безопасности вызывает HTTPException(401).
    """

    # 1. Парсинг целевого сертификата
    leaf_cert = parse_x509_certificate(cert_input)
    if not leaf_cert:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Некорректный формат клиентского сертификата X.509 (ожидается PEM/Base64)",
        )

    # 2. Проверка срока действия
    check_time = at_time or datetime.now(UTC)
    if check_time < leaf_cert.not_valid_before_utc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=(
                "Срок действия клиентского сертификата еще не наступил "
                f"(действителен с: {leaf_cert.not_valid_before_utc})"
            ),
        )
    if check_time > leaf_cert.not_valid_after_utc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=(f"Срок действия клиентского сертификата истек (действителен до: {leaf_cert.not_valid_after_utc})"),
        )

    # 3. Строгий запрет самоподписанных сертификатов
    if leaf_cert.issuer == leaf_cert.subject:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=(
                f"Клиентский сертификат является самоподписанным "
                f"(Subject == Issuer: '{leaf_cert.subject.rfc4514_string()}'). "
                "В боевой Zero-Trust архитектуре самоподписанные сертификаты строго запрещены: "
                "сертификат обязан быть подписан доверенным Root CA."
            ),
        )

    # 4. Разрешение Root CA
    root_ca = get_trusted_root_ca(root_ca_input)
    if not root_ca:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Корневой удостоверяющий центр (Root CA / ca.crt) не настроен на сервере",
        )

    # 5. Проверка цепочки доверия
    if enclave_cert_input:
        enclave_cert = parse_x509_certificate(enclave_cert_input)
        if not enclave_cert:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Некорректный формат промежуточного сертификата Анклава (X-Enclave-Cert)",
            )
        # Проверка срока действия анклава
        if check_time < enclave_cert.not_valid_before_utc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Срок действия промежуточного сертификата Анклава еще не наступил",
            )
        if check_time > enclave_cert.not_valid_after_utc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Срок действия промежуточного сертификата Анклава истек",
            )
        # Проверка, что Анклав подписан Root CA
        if enclave_cert.issuer != root_ca.subject:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    f"Эмитент сертификата Анклава ({enclave_cert.issuer.rfc4514_string()}) "
                    f"не совпадает с Root CA ({root_ca.subject.rfc4514_string()})"
                ),
            )

        # Валидация X.509 расширений Root CA (RFC 5280)
        try:
            root_bc_ext = root_ca.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS)
            if not root_bc_ext.value.ca:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Корневой сертификат Root CA обязан иметь расширение BasicConstraints с флагом CA=True",
                )
            if root_bc_ext.value.path_length is not None and root_bc_ext.value.path_length < 1:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=(
                        "Корневой сертификат Root CA исчерпал лимит вложенности "
                        "центров сертификации (path_length < 1)"
                    ),
                )
        except x509.ExtensionNotFound:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Корневой сертификат Root CA не содержит обязательного расширения BasicConstraints",
            )

        # Валидация X.509 расширений промежуточного CA Анклава (RFC 5280)
        try:
            bc_ext = enclave_cert.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS)
            if not bc_ext.value.ca:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Промежуточный сертификат Анклава обязан иметь расширение BasicConstraints с флагом CA=True",
                )
        except x509.ExtensionNotFound:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Промежуточный сертификат Анклава не содержит обязательного расширения BasicConstraints",
            )

        try:
            ku_ext = enclave_cert.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE)
            if not ku_ext.value.key_cert_sign:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=(
                        "Сертификат Анклава не обладает полномочиями подписи "
                        "сертификатов (KeyUsage: key_cert_sign=False)"
                    ),
                )
        except x509.ExtensionNotFound:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    "Промежуточный сертификат Анклава обязан содержать "
                    "расширение KeyUsage с флагом key_cert_sign=True"
                ),
            )

        try:
            verify_certificate_signature(enclave_cert, root_ca.public_key())
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Сертификат Анклава не прошел верификацию подписи доверенным Root CA: {e}",
            )
        # Проверка, что leaf_cert подписан Анклавом
        if leaf_cert.issuer != enclave_cert.subject:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    f"Эмитент сертификата клиента ({leaf_cert.issuer.rfc4514_string()}) "
                    f"не совпадает с сертификатом Анклава ({enclave_cert.subject.rfc4514_string()})"
                ),
            )
        try:
            verify_certificate_signature(leaf_cert, enclave_cert.public_key())
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Клиентский сертификат не прошел верификацию подписи промежуточным Анклавом: {e}",
            )
        # Проверка отзыва сертификата Анклава в Redis
        enc_serial_dec = str(enclave_cert.serial_number)
        enc_serial_hex = format(enclave_cert.serial_number, "x")
        enc_fp = f"sha256:{hashlib.sha256(enclave_cert.public_bytes(serialization.Encoding.DER)).hexdigest()}"
        enc_cn = extract_cn_from_subject(enclave_cert.subject.rfc4514_string())
        if (
            is_certificate_revoked_in_redis(serial=enc_serial_dec, redis_conn=redis_conn)
            or is_certificate_revoked_in_redis(serial=enc_serial_hex, redis_conn=redis_conn)
            or is_certificate_revoked_in_redis(fingerprint=enc_fp, redis_conn=redis_conn)
            or (enc_cn and is_certificate_revoked_in_redis(agent_id=enc_cn, redis_conn=redis_conn))
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Промежуточный сертификат Анклава отозван в Redis CRL (Parent CA has been revoked)",
            )
    else:
        # Прямая 2-уровневая цепочка: Root CA -> Leaf Cert
        if leaf_cert.issuer != root_ca.subject:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    f"Эмитент сертификата ({leaf_cert.issuer.rfc4514_string()}) "
                    f"не совпадает с доверенным Root CA ({root_ca.subject.rfc4514_string()})"
                ),
            )
        try:
            verify_certificate_signature(leaf_cert, root_ca.public_key())
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Клиентский сертификат не прошел верификацию подписи доверенным Root CA: {e}",
            )

    # 5.1 Валидация X.509 расширений конечного сертификата клиента (leaf_cert)
    try:
        leaf_bc = leaf_cert.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS)
        if leaf_bc.value.ca:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    "Клиентский сертификат конечного узла (leaf) не может "
                    "являться центром сертификации (CA=True запрещен)"
                ),
            )
    except x509.ExtensionNotFound:
        pass

    try:
        leaf_ku = leaf_cert.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE)
        if leaf_ku.value.key_cert_sign:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    "Клиентский сертификат не может обладать полномочиями подписи "
                    "сертификатов (key_cert_sign=True запрещен)"
                ),
            )
        if not leaf_ku.value.digital_signature:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=(
                    "Клиентский сертификат должен иметь право создания цифровой "
                    "подписи (KeyUsage: digital_signature=True)"
                ),
            )
    except x509.ExtensionNotFound:
        pass

    # 6. Проверка отзыва клиентского сертификата в Redis
    serial_dec = str(leaf_cert.serial_number)
    serial_hex = format(leaf_cert.serial_number, "x")
    der_bytes = leaf_cert.public_bytes(serialization.Encoding.DER)
    fp = f"sha256:{hashlib.sha256(der_bytes).hexdigest()}"
    cn = extract_cn_from_subject(leaf_cert.subject.rfc4514_string())

    if (
        is_certificate_revoked_in_redis(serial=serial_dec, redis_conn=redis_conn)
        or is_certificate_revoked_in_redis(serial=serial_hex, redis_conn=redis_conn)
        or is_certificate_revoked_in_redis(fingerprint=fp, redis_conn=redis_conn)
        or (cn and is_certificate_revoked_in_redis(agent_id=cn, redis_conn=redis_conn))
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Клиентский сертификат или идентичность отозваны в Redis CRL (Certificate has been revoked)",
        )

    # 7. Извлечение открытого ключа
    pub_key = leaf_cert.public_key()
    return leaf_cert, pub_key
