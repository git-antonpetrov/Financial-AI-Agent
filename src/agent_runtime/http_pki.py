"""Содержит общие примитивы проверки HTTPS-источников, TLS 1.3 mTLS и сертификатов X.509."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import ssl
from urllib.parse import urlsplit

import httpx
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes


@dataclass(frozen=True, slots=True)
class LoadedMtlsMaterials:
    """Хранит загруженные из PEM-файлов контекст mTLS, сертификаты и закрытый ключ клиента."""

    tls: ssl.SSLContext
    trusted_cas: tuple[x509.Certificate, ...]
    client_certificate: x509.Certificate
    client_key: rsa.RSAPrivateKey
    server_certificate: x509.Certificate


def rsa_pss_padding() -> padding.PSS:
    """Возвращает согласованные параметры подписи RSA-PSS SHA-256.

    Возвращает:
        Объект отступов ``padding.PSS`` с максимальной длиной соли.
    """
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def certificate_is_current(certificate: x509.Certificate, now: datetime) -> bool:
    """Проверяет, что переданный момент времени UTC входит в срок действия сертификата.

    Аргументы:
        certificate: Проверяемый сертификат X.509.
        now: Текущий момент времени UTC с часовым поясом.

    Возвращает:
        ``True``, если ``not_valid_before_utc <= now <= not_valid_after_utc``.
    """
    return certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc


def verify_certificate_issued_by_ca(
    certificate: x509.Certificate,
    trusted_cas: Sequence[x509.Certificate],
    *,
    now: datetime,
    error_message: str,
) -> None:
    """Проверяет, что сертификат напрямую выпущен действующим доверенным CA.

    Аргументы:
        certificate: Проверяемый конечный сертификат X.509.
        trusted_cas: Последовательность доверенных сертификатов CA.
        now: Текущий момент времени UTC с часовым поясом.
        error_message: Сообщение ошибки при отсутствии подтверждения доверенным CA.

    Вызывает:
        ValueError: Сертификат не подтверждён ни одним действующим доверенным CA.
    """
    for ca in trusted_cas:
        try:
            if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                continue
            if not certificate_is_current(ca, now):
                continue
            certificate.verify_directly_issued_by(ca)
            return
        except (InvalidSignature, UnsupportedAlgorithm, ValueError, x509.ExtensionNotFound):
            continue
    raise ValueError(error_message)


def validate_rsa_client_certificate(
    client_certificate: x509.Certificate,
    client_key: rsa.RSAPrivateKey,
    trusted_cas: Sequence[x509.Certificate],
    *,
    now: datetime,
    expired_error: str,
    key_mismatch_error: str,
    untrusted_error: str,
) -> None:
    """Проверяет срок действия клиентского сертификата, ключ RSA и выдачу доверенным CA.

    Аргументы:
        client_certificate: Проверяемый клиентский сертификат X.509.
        client_key: Закрытый RSA-ключ клиента.
        trusted_cas: Последовательность доверенных сертификатов CA платформы.
        now: Текущий момент времени UTC с часовым поясом.
        expired_error: Сообщение ошибки при истёкшем или ещё не действующем сертификате.
        key_mismatch_error: Сообщение ошибки при несовпадении публичного ключа.
        untrusted_error: Сообщение ошибки при отсутствии подтверждения доверенным CA.

    Вызывает:
        ValueError: Сертификат недействителен, не соответствует ключу или не выдан доверенным CA.
    """
    if not certificate_is_current(client_certificate, now):
        raise ValueError(expired_error)
    client_public = client_certificate.public_key()
    if (
        not isinstance(client_public, rsa.RSAPublicKey)
        or client_public.public_numbers() != client_key.public_key().public_numbers()
    ):
        raise ValueError(key_mismatch_error)
    verify_certificate_issued_by_ca(
        client_certificate,
        trusted_cas,
        now=now,
        error_message=untrusted_error,
    )


def validate_https_origin(value: str, *, env_name: str) -> str:
    """Принимает чистый HTTPS origin без пути, параметров, фрагмента и учётных данных.

    Аргументы:
        value: Исходная строка URL из конфигурации или окружения.
        env_name: Имя переменной окружения для текста диагностической ошибки.

    Возвращает:
        Нормализованный origin без завершающего слэша.

    Вызывает:
        ValueError: Адрес не является чистым HTTPS origin.
    """
    error = f"{env_name} должен содержать HTTPS-адрес без пути и учётных данных."
    if not isinstance(value, str):
        raise ValueError(error)
    try:
        target = urlsplit(value)
        if (
            target.scheme != "https"
            or not target.hostname
            or target.username is not None
            or target.password is not None
            or target.path not in ("", "/")
            or target.query != ""
            or target.fragment != ""
            or any(character in value for character in "?#\\")
            or any(ord(character) <= 32 or ord(character) == 127 for character in value)
        ):
            raise ValueError
        normalized = httpx.URL(value)
        normalized_port = normalized.port
        if not normalized.host or (normalized_port is not None and not 1 <= normalized_port <= 65535):
            raise ValueError
    except (ValueError, httpx.InvalidURL):
        raise ValueError(error) from None
    return str(normalized).removesuffix("/")


def validate_mtls_context(tls: ssl.SSLContext, *, error_message: str) -> None:
    """Проверяет, что контекст TLS требует TLS 1.3, имя хоста и сертификат сервера.

    Аргументы:
        tls: Проверяемый клиентский контекст TLS.
        error_message: Сообщение ошибки при ослабленных настройках TLS.

    Вызывает:
        ValueError: Контекст не обеспечивает строгие требования TLS 1.3 mTLS.
    """
    if (
        not isinstance(tls, ssl.SSLContext)
        or not tls.check_hostname
        or tls.verify_mode != ssl.CERT_REQUIRED
        or tls.minimum_version < ssl.TLSVersion.TLSv1_3
    ):
        raise ValueError(error_message)


def load_mtls_materials(
    *,
    ca_path: str,
    cert_path: str,
    key_path: str,
    server_cert_path: str,
    load_error_message: str,
    key_type_error_message: str,
) -> LoadedMtlsMaterials:
    """Загружает доверенные CA, mTLS-контекст клиента, ключ RSA и сертификат подписи сервера.

    Аргументы:
        ca_path: Путь к PEM-файлу доверенных центров сертификации.
        cert_path: Путь к PEM-файлу клиентского сертификата.
        key_path: Путь к PEM-файлу незашифрованного закрытого ключа клиента.
        server_cert_path: Путь к PEM-файлу сертификата подписи сервера.
        load_error_message: Сообщение при ошибке чтения файлов или разбора PEM.
        key_type_error_message: Сообщение при типе клиентского ключа, отличном от RSA.

    Возвращает:
        Структуру ``LoadedMtlsMaterials`` со всеми загруженными материалами.

    Вызывает:
        ValueError: Не удалось загрузить материалы или клиентский ключ не является RSA.
    """
    try:
        ca_bundle = Path(ca_path).read_bytes()
        trusted_cas = tuple(x509.load_pem_x509_certificates(ca_bundle))
        if not trusted_cas:
            raise ValueError("Пустой набор доверенных CA.")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.check_hostname = True
        tls.verify_mode = ssl.CERT_REQUIRED
        tls.load_verify_locations(cadata=ca_bundle.decode("utf-8"))
        tls.load_cert_chain(certfile=cert_path, keyfile=key_path, password="")
        client_cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
        loaded_key: PrivateKeyTypes = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
        server_cert = x509.load_pem_x509_certificate(Path(server_cert_path).read_bytes())
    except (OSError, TypeError, UnsupportedAlgorithm, ValueError):
        raise ValueError(load_error_message) from None

    if not isinstance(loaded_key, rsa.RSAPrivateKey):
        raise ValueError(key_type_error_message)

    return LoadedMtlsMaterials(
        tls=tls,
        trusted_cas=trusted_cas,
        client_certificate=client_cert,
        client_key=loaded_key,
        server_certificate=server_cert,
    )


def read_limited_identity_body(
    response: httpx.Response,
    limit: int,
    *,
    compressed_error: str,
    size_error: str,
) -> bytes:
    """Читает точные нераспакованные байты ответа не длиннее заданного предела.

    Аргументы:
        response: Потоковый HTTP-ответ ``httpx``.
        limit: Максимально допустимый размер тела ответа в байтах.
        compressed_error: Сообщение ошибки при ``Content-Encoding``, отличном от ``identity``.
        size_error: Сообщение ошибки при превышении допустимого размера ответа.

    Возвращает:
        Сырые байты тела HTTP-ответа.

    Вызывает:
        ValueError: Ответ сжат или превышает допустимый размер.
    """
    encoding = response.headers.get("content-encoding", "identity").lower()
    if encoding != "identity":
        raise ValueError(compressed_error)
    body = bytearray()
    for chunk in response.iter_raw(chunk_size=4096):
        if len(body) + len(chunk) > limit:
            raise ValueError(size_error)
        body.extend(chunk)
    return bytes(body)


def extract_media_type(headers: httpx.Headers) -> str:
    """Извлекает нормализованный тип содержимого из заголовка ``Content-Type``.

    Аргументы:
        headers: Набор заголовков HTTP-ответа.

    Возвращает:
        MIME-тип в нижнем регистре без параметров кодировки.
    """
    return headers.get("content-type", "").partition(";")[0].strip().lower()
