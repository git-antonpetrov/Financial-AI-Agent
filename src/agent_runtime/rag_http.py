"""Подключает подграф к чтению документов по mTLS с подписями запросов и квитанций."""

import base64
import json
import os
import re
import secrets
import ssl
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from src.common.rag_wire import receipt_payload, request_payload, response_receipt

from .rag import MAX_RAG_HITS, RagHit, RagSearchError

_URL_ENV = "AGENT_RUNTIME_RAG_URL"
_CA_ENV = "AGENT_RUNTIME_RAG_CA"
_CERT_ENV = "AGENT_RUNTIME_RAG_CLIENT_CERT"
_KEY_ENV = "AGENT_RUNTIME_RAG_CLIENT_KEY"
_SERVER_CERT_ENV = "AGENT_RUNTIME_RAG_SERVER_CERT"
_SEARCH_PATH = "/api/v1/rag/search"
_SOURCE_PATH = "/api/v1/rag/sources/{document_id}/{version}"
_MAX_QUERY_LENGTH = 8192
_MAX_RESPONSE_BYTES = 64 * 1024
_MAX_SOURCE_BYTES = 1024 * 1024
_TIMEOUT = httpx.Timeout(10.0, connect=3.0)
_SEARCH_ERROR = "Сервис поиска не вернул пригодный результат."


class HttpRagSearch:
    """Получает ограниченные выдержки по заранее настроенному защищённому адресу."""

    def __init__(
        self,
        origin: str,
        tls: ssl.SSLContext,
        *,
        client_key: rsa.RSAPrivateKey,
        server_certificate: x509.Certificate,
    ) -> None:
        """Принимает доверенный HTTPS origin и ключи проверки подписей."""
        self._origin = _validate_origin(origin)
        if (
            not tls.check_hostname
            or tls.verify_mode != ssl.CERT_REQUIRED
            or tls.minimum_version < ssl.TLSVersion.TLSv1_3
        ):
            raise ValueError("Для поиска необходим TLS 1.3 с проверкой имени и сертификата сервера.")
        if not _certificate_is_current(server_certificate, datetime.now(UTC)):
            raise ValueError("Сертификат подписи сервера сейчас недействителен.")
        server_key = server_certificate.public_key()
        if not isinstance(server_key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
            raise ValueError("Ключ подписи сервера должен быть RSA или ECDSA.")
        self._tls = tls
        self._client_key = client_key
        self._server_certificate = server_certificate
        self._server_key = server_key

    @classmethod
    def from_env(cls) -> "HttpRagSearch | None":
        """Создаёт клиент из окружения при наличии полного комплекта параметров."""
        settings = tuple(
            os.environ.get(name, "") for name in (_URL_ENV, _CA_ENV, _CERT_ENV, _KEY_ENV, _SERVER_CERT_ENV)
        )
        if not any(settings):
            return None
        if not all(settings):
            raise ValueError("Для поиска задай адрес, CA, клиентский сертификат и ключ, сертификат подписи сервера.")
        origin, ca, certificate, key, server_certificate = settings
        try:
            ca_bundle = Path(ca).read_bytes()
            trusted_cas = x509.load_pem_x509_certificates(ca_bundle)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            tls.minimum_version = ssl.TLSVersion.TLSv1_3
            tls.load_verify_locations(cadata=ca_bundle.decode("ascii"))
            tls.load_cert_chain(certfile=certificate, keyfile=key, password="")
            client_key = serialization.load_pem_private_key(Path(key).read_bytes(), password=None)
            signing_certificate = x509.load_pem_x509_certificate(Path(server_certificate).read_bytes())
        except (OSError, TypeError, UnsupportedAlgorithm, ValueError):
            raise ValueError("Не удалось загрузить сертификаты или закрытый ключ поиска.") from None
        if not isinstance(client_key, rsa.RSAPrivateKey):
            raise ValueError("Ключ подписи клиента должен быть RSA.")
        _verify_signing_certificate(signing_certificate, trusted_cas)
        return cls(origin, tls, client_key=client_key, server_certificate=signing_certificate)

    def search(self, query: str) -> tuple[RagHit, ...]:
        """Вызывает поиск и возвращает проверенные выдержки без раскрытия ошибок транспорта."""
        if not isinstance(query, str) or len(query) > _MAX_QUERY_LENGTH or not query.strip():
            raise RagSearchError(_SEARCH_ERROR)
        try:
            content = json.dumps({"query": query}, ensure_ascii=False).encode("utf-8")
            body = self._request("POST", _SEARCH_PATH, content, "application/json", _MAX_RESPONSE_BYTES)
            return self._parse_reply(body)
        except (RecursionError, TypeError, ValueError):
            raise RagSearchError(_SEARCH_ERROR) from None

    def read_source(self, document_id: str, version: str) -> str:
        """Возвращает проверенный UTF-8-текст конкретной версии источника."""
        try:
            path = _source_path(document_id, version)
            body = self._request("GET", path, b"", "text/plain", _MAX_SOURCE_BYTES)
            return body.decode("utf-8")
        except (TypeError, ValueError):
            raise RagSearchError(_SEARCH_ERROR) from None

    def _request(self, method: str, path: str, content: bytes, media_type: str, limit: int) -> bytes:
        """Подписывает точные байты запроса и привязывает ответ к этому вызову."""
        try:
            timestamp = str(int(time.time()))
            nonce = secrets.token_urlsafe(32)
            signed_request = request_payload(method, path, timestamp, nonce, content)
            signature = self._client_key.sign(signed_request, _rsa_padding(), hashes.SHA256())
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
                    body = _read_reply(response, limit)
                    self._verify_reply(response, nonce, signed_request, body)
                    response.raise_for_status()
                    content_type = response.headers.get("content-type", "").partition(";")[0].strip().lower()
                    if content_type != media_type:
                        raise ValueError
                    return body
        except (httpx.HTTPError, InvalidSignature, OSError, UnsupportedAlgorithm, ValueError):
            raise RagSearchError(_SEARCH_ERROR) from None

    def _verify_reply(self, response: httpx.Response, nonce: str, signed_request: bytes, body: bytes) -> None:
        """Проверяет единственную квитанцию ключом, установленным в окружении рантайма."""
        if not _certificate_is_current(self._server_certificate, datetime.now(UTC)):
            raise InvalidSignature
        values = response.headers.get_list("x-server-signature")
        if len(values) != 1 or not values[0] or len(values[0]) > 2048:
            raise InvalidSignature
        signature = base64.b64decode(values[0], validate=True)
        payload = receipt_payload(response_receipt(nonce, signed_request, response.status_code, body))
        if isinstance(self._server_key, rsa.RSAPublicKey):
            self._server_key.verify(signature, payload, _rsa_padding(), hashes.SHA256())
        else:
            self._server_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))

    def _parse_reply(self, body: bytes) -> tuple[RagHit, ...]:
        """Проверяет форму ответа и не разрешает ссылки за пределами сервиса поиска."""
        payload = json.loads(body.decode("utf-8"))
        if not isinstance(payload, dict) or set(payload) != {"hits"}:
            raise ValueError
        hits = payload["hits"]
        if not isinstance(hits, list) or len(hits) > MAX_RAG_HITS:
            raise ValueError
        return tuple(self._parse_hit(hit) for hit in hits)

    def _parse_hit(self, hit: object) -> RagHit:
        """Привязывает ссылку к идентификатору, версии и настроенному origin."""
        if not isinstance(hit, dict):
            raise ValueError
        path = _source_path(hit.get("document_id"), hit.get("version"))
        if hit.get("source_url") != path:
            raise ValueError
        return RagHit(**(hit | {"source_url": f"{self._origin}{path}"}))


def _certificate_is_current(certificate: x509.Certificate, now: datetime) -> bool:
    """Проверяет, что время входит в период действия сертификата."""
    return certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc


def _verify_signing_certificate(certificate: x509.Certificate, trusted_cas: list[x509.Certificate]) -> None:
    """Проверяет текущий сертификат подписи, выпущенный доверенным CA напрямую."""
    now = datetime.now(UTC)
    if not _certificate_is_current(certificate, now):
        raise ValueError("Сертификат подписи сервера сейчас недействителен.")
    for ca in trusted_cas:
        try:
            if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                continue
            if not _certificate_is_current(ca, now):
                continue
            certificate.verify_directly_issued_by(ca)
            return
        except (InvalidSignature, UnsupportedAlgorithm, ValueError, x509.ExtensionNotFound):
            continue
    raise ValueError("Сертификат подписи сервера должен быть выдан доверенным центром платформы.")


def _rsa_padding() -> padding.PSS:
    """Возвращает согласованные параметры подписи RSA-PSS SHA-256."""
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def _source_path(document_id: object, version: object) -> str:
    """Составляет путь из положительного идентификатора и хеша версии."""
    if (
        not isinstance(document_id, str)
        or re.fullmatch(r"[1-9][0-9]{0,18}", document_id) is None
        or not isinstance(version, str)
        or re.fullmatch(r"[0-9a-f]{64}", version) is None
    ):
        raise ValueError
    return _SOURCE_PATH.format(document_id=document_id, version=version)


def _validate_origin(value: str) -> str:
    """Принимает HTTPS origin без параметров, пользовательских данных или пути."""
    error = f"{_URL_ENV} должен содержать HTTPS-адрес без пути и учётных данных."
    try:
        target = urlsplit(value)
        if (
            target.scheme != "https"
            or not target.hostname
            or target.username is not None
            or target.password is not None
            or target.path not in ("", "/")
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


def _read_reply(response: httpx.Response, limit: int) -> bytes:
    """Читает ограниченное число точных байтов ответа без распаковки."""
    encoding = response.headers.get("content-encoding", "identity").lower()
    if encoding != "identity":
        raise ValueError
    body = bytearray()
    for chunk in response.iter_raw(chunk_size=4096):
        if len(body) + len(chunk) > limit:
            raise ValueError
        body.extend(chunk)
    return bytes(body)
