"""Подключает подграф к чтению документов по mTLS с подписями запросов и квитанций."""

import base64
from datetime import UTC, date, datetime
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

from src.common.rag_wire import REPORT_PATH, REQUEST_PATH, TOPICS, receipt_payload, request_payload, response_receipt

from ..privacy.engine import PrivacyEngine
from ..privacy.validator import sanitize_exception_message
from ..shared.http_pki import (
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
from .graph import MAX_RAG_HITS, RagHit, RagSearchError, redact_rag_text_safe

_URL_ENV = "AGENT_RUNTIME_RAG_URL"
_CA_ENV = "AGENT_RUNTIME_RAG_CA"
_CERT_ENV = "AGENT_RUNTIME_RAG_CLIENT_CERT"
_KEY_ENV = "AGENT_RUNTIME_RAG_CLIENT_KEY"
_SERVER_CERT_ENV = "AGENT_RUNTIME_RAG_SERVER_CERT"
_SEARCH_PATH = "/api/v1/rag/search"
_SOURCE_PATH = "/api/v1/rag/sources/{document_id}/{version}"
_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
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
        privacy_engine: PrivacyEngine | None = None,
    ) -> None:
        """Принимает доверенный HTTPS origin и ключи проверки подписей.

        Аргументы:
            origin: Базовый HTTPS-адрес шлюза или админ-сервера без пути.
            tls: Настроенный клиентский контекст TLS 1.3 с проверкой хоста и сервера.
            client_key: Закрытый RSA-ключ для подписи исходящих запросов.
            server_certificate: Доверенный сертификат подписи сервера поиска.
            privacy_engine: Необязательный движок ПДн для очистки заголовков и фрагментов.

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
        self._privacy_engine = privacy_engine

    @classmethod
    def from_env(cls) -> "HttpRagSearch | None":
        """Создаёт клиент из окружения при наличии полного комплекта параметров.

        Возвращает:
            Экземпляр ``HttpRagSearch`` или ``None``, если переменные поиска не заданы.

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

    def search(self, query: str, *, as_of: date | None = None, category: str | None = None) -> tuple[RagHit, ...]:
        """Вызывает поиск и возвращает проверенные выдержки без раскрытия ошибок транспорта.

        Аргументы:
            query: Поисковый запрос пользователя.
            as_of: Дата применимости, по умолчанию текущая.
            category: Код раздела общего корпуса.

        Возвращает:
            Кортеж проверенных фрагментов ``RagHit``.

        Вызывает:
            RagSearchError: Запрос некорректен, транспорт отказал или подпись сервера неверна.
        """
        if not isinstance(query, str) or len(query) > _MAX_QUERY_LENGTH or not query.strip():
            raise RagSearchError(_SEARCH_ERROR)
        try:
            payload = {"query": query}
            if as_of is not None:
                payload["as_of"] = as_of.isoformat()
            if category is not None:
                payload["category"] = category
            content = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            body = self._request("POST", _SEARCH_PATH, content, "application/json", _MAX_RESPONSE_BYTES)
            hits = self._parse_reply(body)
            for hit in hits:
                if as_of is not None or "." in hit.version:
                    if not hit.version.endswith(f".{as_of or 'current'}"):
                        raise ValueError
            if not hits:
                self._suggest_topic(query)
            return hits
        except (RecursionError, TypeError, ValueError):
            raise RagSearchError(_SEARCH_ERROR) from None

    def _suggest_topic(self, query: str) -> None:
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

    def read_source(self, document_id: str, version: str, *, offset: int = 0) -> str:
        """Возвращает проверенный UTF-8-текст конкретной версии источника.

        Аргументы:
            document_id: UUID редакции либо старый числовой идентификатор.
            version: Поколение с позицией и датой применимости либо старый SHA-256 версии.
            offset: Смещение начала порции от позиции найденного блока. Ноль возвращает контекст.

        Возвращает:
            Текстовое содержимое источника в кодировке UTF-8.

        Вызывает:
            RagSearchError: Идентификаторы неверны или сервер не подтвердил подпись ответа.
        """
        try:
            if type(offset) is not int or not 0 <= offset <= 999999999:
                raise ValueError
            if offset:
                if not isinstance(version, str) or version.count(".") != 2:
                    raise ValueError
                prefix, day = version.rsplit(".", 1)
                version = f"{prefix}.{offset}.{day}"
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

    def _parse_reply(self, body: bytes) -> tuple[RagHit, ...]:
        """Проверяет форму ответа и не разрешает ссылки за пределами сервиса поиска."""
        payload = json.loads(body.decode("utf-8"))
        if not isinstance(payload, dict) or set(payload) not in ({"hits"}, {"hits", "status", "unavailable"}):
            raise ValueError
        hits = payload["hits"]
        if not isinstance(hits, list) or len(hits) > MAX_RAG_HITS:
            raise ValueError
        if "status" in payload:
            unavailable = payload["unavailable"]
            if not isinstance(unavailable, list) or any(v not in ("semantic", "fts", "rerank") for v in unavailable):
                raise ValueError
            if payload["status"] != ("partial" if unavailable else ("ok" if hits else "empty")):
                raise ValueError
            if unavailable and not hits:
                raise RagSearchError(_SEARCH_ERROR)
        return tuple(self._parse_hit(hit, bool(payload.get("unavailable"))) for hit in hits)

    def _parse_hit(self, hit: object, partial: bool = False) -> RagHit:
        """Привязывает ссылку к идентификатору, версии и origin и редактирует ПДн/секреты."""
        if not isinstance(hit, dict):
            raise ValueError
        path = _source_path(hit.get("document_id"), hit.get("version"))
        if hit.get("source_url") != path:
            raise ValueError
        doc_id = str(hit["document_id"])
        if "." in hit["version"]:
            # Служебные координаты доступны по подписанной ссылке. В граф передаётся очищенный путь.
            hit = hit.copy()
            section = hit.pop("path", "")
            page = hit.pop("page", None)
            locator = hit.pop("locator", "")
            if (
                not isinstance(section, str)
                or not isinstance(locator, str)
                or (page is not None and (type(page) is not int or page < 1))
            ):
                raise ValueError
        else:
            section, page = "", None
        raw_title = hit.get("title")
        raw_snippet = hit.get("snippet")
        if not isinstance(raw_title, str) or not isinstance(raw_snippet, str):
            raise ValueError
        safe_title = redact_rag_text_safe(
            raw_title,
            privacy_engine=self._privacy_engine,
            scope_id=doc_id,
            max_length=160,
        )
        safe_snippet = redact_rag_text_safe(
            " · ".join(
                filter(
                    None,
                    (
                        "Упрощённый поиск" if partial else "",
                        section,
                        f"стр. {page}" if page else "",
                        raw_snippet,
                    ),
                )
            ),
            privacy_engine=self._privacy_engine,
            scope_id=doc_id,
            max_length=8192,
        )
        try:
            return RagHit(
                **(
                    hit
                    | {
                        "title": safe_title,
                        "snippet": safe_snippet,
                        "source_url": f"{self._origin}{path}",
                    }
                )
            )
        except ValueError as exc:
            raise ValueError(sanitize_exception_message(exc)) from None


def _source_path(document_id: object, version: object) -> str:
    """Принимает только согласованные пары идентификаторов и версий."""
    if isinstance(document_id, str) and re.fullmatch(_UUID, document_id) and isinstance(version, str):
        if not re.fullmatch(
            rf"{_UUID}\.(?:[0-9]{{1,12}}\.(?:[1-9][0-9]{{0,8}}\.)?)?(?:current|[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}})",
            version,
        ):
            raise ValueError
        when = version.split(".")[-1]
        if when != "current":
            date.fromisoformat(when)
        return _SOURCE_PATH.format(document_id=document_id, version=version)
    if (
        not isinstance(document_id, str)
        or re.fullmatch(r"[1-9][0-9]{0,18}", document_id) is None
        or not isinstance(version, str)
        or re.fullmatch(r"[0-9a-f]{64}", version) is None
    ):
        raise ValueError
    return _SOURCE_PATH.format(document_id=document_id, version=version)
