"""Читает утверждённые материалы по mTLS с подписью каждого обмена."""

import base64
from datetime import UTC, datetime
from pathlib import Path
import re
import secrets
import ssl
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
import httpx

from src.common.wire.connector import canonical_json, decode_json, knowledge_schemas, validate_payload
from src.common.wire.rag import SOURCE_PATTERN, SOURCE_PREFIX, receipt_payload, request_payload, response_receipt

_SEARCH = "/api/v1/rag/search"
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def _source_path(document_id: str, version: str) -> str:
    """Не допускает подмену адреса или произвольный путь при дочитывании."""
    path = f"{SOURCE_PREFIX}{document_id}/{version}"
    if not SOURCE_PATTERN.fullmatch(path) or "/" in document_id or "/" in version:
        raise ValueError("Недопустимая ссылка на источник.")
    return path


def limited_body(response: httpx.Response, limit: int, media_type: str) -> bytes:
    """Ограничивает поток до декодирования, отклоняет сжатие и перенаправления."""
    if (
        response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity"
        or response.headers.get("content-type", "").partition(";")[0].strip().lower() != media_type
    ):
        raise ValueError("Недопустимый ответ поставщика.")
    data = bytearray()
    for chunk in response.iter_raw():
        if len(data) + len(chunk) > limit:
            raise ValueError("Превышен размер ответа.")
        data.extend(chunk)
    return bytes(data)


class RagDriver:
    """Изолирует клиентский ключ чтения и закреплённый открытый ключ квитанций."""

    def __init__(
        self, origin: str, tls: ssl.SSLContext, client_key: rsa.RSAPrivateKey, server_certificate: x509.Certificate,
    ) -> None:
        if not re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::[0-9]+)?", origin):
            raise ValueError("Недопустимый адрес API.")
        if (
            not tls.check_hostname or tls.verify_mode != ssl.CERT_REQUIRED
            or not isinstance(client_key, rsa.RSAPrivateKey) or client_key.key_size < 2048
        ):
            raise ValueError("Недопустимая конфигурация TLS.")
        self.origin = origin
        self.tls = tls
        self.key = client_key
        self.certificate = server_certificate

    @classmethod
    def from_volume(cls) -> "RagDriver":
        """Загружает выделенный комплект чтения из тома драйвера."""
        root = Path("/app/certs")
        tls = ssl.create_default_context(cafile=str(root / "ca.crt"))
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        key_file = root / "rag_driver.key"
        tls.load_cert_chain(root / "rag_driver.crt", key_file)
        key = serialization.load_pem_private_key(key_file.read_bytes(), password=None)
        certificate = x509.load_pem_x509_certificate((root / "admin_server.crt").read_bytes())
        ca = x509.load_pem_x509_certificate((root / "ca.crt").read_bytes())
        client = x509.load_pem_x509_certificate((root / "rag_driver.crt").read_bytes())
        now = datetime.now(UTC)
        if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError("Требуется сертификат центра сертификации.")
        for item in (ca, client, certificate):
            if not item.not_valid_before_utc <= now <= item.not_valid_after_utc:
                raise ValueError("Сертификат недействителен.")
        for item in (client, certificate):
            item.verify_directly_issued_by(ca)
        return cls("https://admin-server.internal", tls, key, certificate)

    def _request(self, path: str, payload: dict | None = None) -> bytes:
        method, content, mime = ("GET", b"", "text/plain") if payload is None else (
            "POST", canonical_json(payload), "application/json"
        )
        nonce, stamp = secrets.token_urlsafe(32), str(int(time.time()))
        signed = request_payload(method, path, stamp, nonce, content)
        headers = {
            "X-Signature": base64.b64encode(self.key.sign(signed, _PSS, hashes.SHA256())).decode(),
            "X-Timestamp": stamp, "X-Nonce": nonce, "Accept-Encoding": "identity", "Accept": mime,
        }
        if payload is not None:
            headers["Content-Type"] = mime
        with httpx.Client(verify=self.tls, timeout=8, trust_env=False, follow_redirects=False) as client:
            with client.stream(method, self.origin + path, content=content, headers=headers) as response:
                body = limited_body(response, 1048576 if method == "GET" else 65536, mime)
                signatures = response.headers.get_list("x-server-signature")
        if not self.certificate.not_valid_before_utc <= datetime.now(UTC) <= self.certificate.not_valid_after_utc:
            raise InvalidSignature
        if len(signatures) != 1 or not 0 < len(signatures[0]) <= 2048:
            raise InvalidSignature
        signature = base64.b64decode(signatures[0], validate=True)
        receipt = receipt_payload(response_receipt(nonce, signed, 200, body))
        key = self.certificate.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, receipt, _PSS, hashes.SHA256())
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, receipt, ec.ECDSA(hashes.SHA256()))
        else:
            raise InvalidSignature
        return body

    def execute(self, action: str, arguments: dict) -> dict:
        """Привязывает ответ к адресу источника и выдаёт не более 8192 символов за чтение."""
        inputs, output = knowledge_schemas(action)
        validate_payload(inputs, arguments)
        if action == "rag_search":
            result = self._search(arguments)
        else:
            if "source_url" in arguments:
                url = arguments["source_url"]
                if not url.startswith(self.origin + SOURCE_PREFIX) or {"document_id", "version"} & arguments.keys():
                    raise ValueError("Неверная ссылка на источник.")
                document, version = url.removeprefix(self.origin + SOURCE_PREFIX).split("/")
            elif "document_id" in arguments and "version" in arguments:
                document, version = arguments["document_id"], arguments["version"]
            else:
                raise ValueError("Не указан источник.")
            path = _source_path(document, version)
            generation, position, *page, day = version.split(".")
            if page:
                if action != "rag_read" or "source_url" not in arguments:
                    raise ValueError("Смещение фрагмента допустимо только в ссылке для чтения.")
                version = f"{generation}.{position}.{day}"
            if action == "rag_read":
                offset = arguments.get("offset", 0)
                if offset and "document_id" in arguments:
                    path = f"{SOURCE_PREFIX}{document}/{generation}.{position}.{offset}.{day}"
                    offset = 0
                source = self._request(path).decode()
                result = {"status": "empty", "hits": []}
                if offset < len(source):
                    result = {"status": "ok", "hits": [{
                        "title": document, "document_id": document, "version": version,
                        "snippet": source[offset:offset + 8192], "source_url": self.origin + path,
                    }]}
                    if offset + 8192 < len(source):
                        result["next_offset"] = offset + 8192
            else:
                result = self._search({"operation": action, "source": path})
        validate_payload(output, result)
        return result

    def _search(self, arguments: dict) -> dict:
        data = decode_json(self._request(_SEARCH, arguments))
        if data.keys() not in ({"hits"}, {"hits", "status", "unavailable"}):
            raise ValueError("Неизвестный формат выдачи.")
        hits = data["hits"]
        for hit in hits:
            if hit["version"].count(".") != 2 or hit["source_url"] != _source_path(hit["document_id"], hit["version"]):
                raise ValueError("Несогласованная ссылка.")
            if "query" in arguments:
                if not hit["version"].endswith("." + arguments.get("as_of", "current")):
                    raise ValueError("Выдана редакция на другую дату.")
            hit["source_url"] = self.origin + hit["source_url"]
            for field in ("path", "locator"):
                if not hit.get(field):
                    hit.pop(field, None)
        return {"hits": hits, "status": data.get("status", "ok" if hits else "empty")}
