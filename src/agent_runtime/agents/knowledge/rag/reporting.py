"""Передаёт служебные отчёты и заявки по mTLS с подписями запросов и квитанций."""

import base64
from datetime import UTC, datetime
import json
import os
import re
import secrets
import ssl
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
import httpx

from src.common.wire.rag import REPORT_PATH, REQUEST_PATH, TOPICS, receipt_payload, request_payload, response_receipt

from ....shared.http_pki import (
    certificate_is_current,
    extract_media_type,
    load_mtls_materials,
    read_limited_identity_body,
    rsa_pss_padding,
    validate_https_origin,
    validate_mtls_context,
    validate_rsa_client_certificate,
    verify_certificate_issued_by_ca,
)
from .excerpts import RagSearchError

_URL_ENV = "AGENT_RUNTIME_RAG_URL"
_CA_ENV = "AGENT_RUNTIME_RAG_CA"
_CERT_ENV = "AGENT_RUNTIME_RAG_CLIENT_CERT"
_KEY_ENV = "AGENT_RUNTIME_RAG_CLIENT_KEY"
_SERVER_CERT_ENV = "AGENT_RUNTIME_RAG_SERVER_CERT"
_TIMEOUT = httpx.Timeout(10.0, connect=3.0)
_SEARCH_ERROR = "Сервис поиска не вернул пригодный результат."


class RagReportingClient:
    """Отправляет отчёты и заявки по защищённому каналу без доступа к чтению корпуса."""

    def __init__(
        self,
        origin: str,
        tls: ssl.SSLContext,
        *,
        client_key: rsa.RSAPrivateKey,
        server_certificate: x509.Certificate,
    ) -> None:
        """Принимает доверенный HTTPS origin и ключи проверки подписей.

        Аргументы:
            origin: Базовый HTTPS-адрес шлюза или админ-сервера без пути.
            tls: Настроенный клиентский контекст TLS 1.3 с проверкой хоста и сервера.
            client_key: Закрытый RSA-ключ для подписи исходящих запросов.
            server_certificate: Доверенный сертификат подписи сервера поиска.

        Вызывает:
            ValueError: Адрес, настройки TLS, срок сертификата или тип ключа некорректны.
        """
        self._origin = validate_https_origin(origin, env_name=_URL_ENV)
        validate_mtls_context(
            tls,
            error_message="Для поиска необходим TLS 1.3 с проверкой имени и сертификата сервера.",
        )
        if not certificate_is_current(server_certificate, datetime.now(UTC)):
            raise ValueError("Сертификат подписи сервера сейчас недействителен.")
        server_key = server_certificate.public_key()
        if not isinstance(server_key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
            raise ValueError("Ключ подписи сервера должен быть RSA или ECDSA.")
        self._tls = tls
        self._client_key = client_key
        self._server_certificate = server_certificate
        self._server_key = server_key

    @classmethod
    def from_env(cls) -> "RagReportingClient | None":
        """Создаёт клиент из окружения при наличии полного комплекта параметров.

        Возвращает:
            Экземпляр ``RagReportingClient`` или ``None``, если переменные поиска не заданы.

        Вызывает:
            ValueError: Задан неполный комплект настроек или сертификаты/ключи недействительны.
        """
        settings = tuple(
            os.environ.get(name, "").strip() for name in (_URL_ENV, _CA_ENV, _CERT_ENV, _KEY_ENV, _SERVER_CERT_ENV)
        )
        if not any(settings):
            return None
        if not all(settings):
            raise ValueError("Для поиска задай адрес, CA, клиентский сертификат и ключ, сертификат подписи сервера.")
        origin, ca, certificate, key, server_certificate = settings
        materials = load_mtls_materials(
            ca_path=ca,
            cert_path=certificate,
            key_path=key,
            server_cert_path=server_certificate,
            load_error_message="Не удалось загрузить сертификаты или закрытый ключ поиска.",
            key_type_error_message="Ключ подписи клиента должен быть RSA.",
        )
        now = datetime.now(UTC)
        validate_rsa_client_certificate(
            materials.client_certificate,
            materials.client_key,
            materials.trusted_cas,
            now=now,
            expired_error="Клиентский сертификат поиска сейчас недействителен.",
            key_mismatch_error="Клиентский сертификат поиска не соответствует закрытому ключу.",
            untrusted_error="Клиентский сертификат поиска должен быть выдан доверенным центром платформы.",
        )
        if not certificate_is_current(materials.server_certificate, now):
            raise ValueError("Сертификат подписи сервера сейчас недействителен.")
        verify_certificate_issued_by_ca(
            materials.server_certificate,
            materials.trusted_cas,
            now=now,
            error_message="Сертификат подписи сервера должен быть выдан доверенным центром платформы.",
        )
        return cls(
            origin,
            materials.tls,
            client_key=materials.client_key,
            server_certificate=materials.server_certificate,
        )

    def suggest_topic(self, query: str) -> None:
        """Передаёт только известный номер закона, не меняя исход поиска при отказе заявок."""
        for topic in TOPICS:
            if re.search(rf"(?<![\w-]){re.escape(topic)}(?![\w-])", query, re.IGNORECASE):
                try:
                    content = json.dumps({"topic": topic}).encode()
                    self._request("POST", REQUEST_PATH, content, "application/json", 1024)
                except RagSearchError:
                    pass
                return

    def report(self, metrics: dict) -> None:
        """Отправляет обезличенные показатели и проверяет подписанную квитанцию сервера."""
        content = json.dumps(metrics, allow_nan=False).encode()
        self._request("POST", REPORT_PATH, content, "application/json", 1024)

    def _request(self, method: str, path: str, content: bytes, media_type: str, limit: int) -> bytes:
        """Подписывает точные байты запроса и привязывает ответ к этому вызову."""
        try:
            timestamp = str(int(time.time()))
            nonce = secrets.token_urlsafe(32)
            signed_request = request_payload(method, path, timestamp, nonce, content)
            signature = self._client_key.sign(signed_request, rsa_pss_padding(), hashes.SHA256())
            headers = {
                "X-Signature": base64.b64encode(signature).decode("ascii"),
                "X-Timestamp": timestamp,
                "X-Nonce": nonce,
                "Accept": media_type,
                "Accept-Encoding": "identity",
            }
            if method == "POST":
                headers["Content-Type"] = "application/json"
            with httpx.Client(verify=self._tls, timeout=_TIMEOUT, trust_env=False, follow_redirects=False) as client:
                with client.stream(method, f"{self._origin}{path}", content=content, headers=headers) as response:
                    body = read_limited_identity_body(
                        response,
                        limit,
                        compressed_error="Запрещено сжатие ответа сервиса поиска.",
                        size_error="Размер ответа сервиса поиска превышает допустимый предел.",
                    )
                    self._verify_reply(response, nonce, signed_request, body)
                    response.raise_for_status()
                    if extract_media_type(response.headers) != media_type:
                        raise ValueError
                    return body
        except (httpx.HTTPError, InvalidSignature, OSError, UnsupportedAlgorithm, ValueError):
            raise RagSearchError(_SEARCH_ERROR) from None

    def _verify_reply(self, response: httpx.Response, nonce: str, signed_request: bytes, body: bytes) -> None:
        """Проверяет единственную квитанцию ключом, установленным в окружении рантайма."""
        if not certificate_is_current(self._server_certificate, datetime.now(UTC)):
            raise InvalidSignature
        values = response.headers.get_list("x-server-signature")
        if len(values) != 1 or not values[0] or len(values[0]) > 2048:
            raise InvalidSignature
        signature = base64.b64decode(values[0], validate=True)
        payload = receipt_payload(response_receipt(nonce, signed_request, response.status_code, body))
        if isinstance(self._server_key, rsa.RSAPublicKey):
            self._server_key.verify(signature, payload, rsa_pss_padding(), hashes.SHA256())
        else:
            self._server_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
