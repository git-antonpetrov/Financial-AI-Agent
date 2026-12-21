"""Выполняет запросы mTLS с ключом, который хранится в Windows."""

import os
import re
import subprocess
from collections.abc import Callable
from http.client import parse_headers
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from urllib.parse import urlsplit

import requests
from requests import PreparedRequest, Response
from requests.exceptions import ConnectionError, InvalidURL, RequestException, SSLError, Timeout, TooManyRedirects
from requests.structures import CaseInsensitiveDict
from requests.utils import get_encoding_from_headers

from .identity import EnrollmentError, WindowsIdentity, get_active_windows_identity, windows_system_binary

_HTTP_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: (.*))?")
_METHOD = re.compile(r"[A-Z]+")
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HEADER_VALUE = re.compile(r"[\t\x20-\x7e]*")


def _request_data(request: PreparedRequest) -> tuple[list[str], dict[str, str], bytes | None]:
    """Передаёт URL и заголовки в окружении curl, а исходные байты тела через stdin."""
    url = request.url or ""
    origin = urlsplit(url)
    if origin.scheme != "https" or not origin.hostname or origin.username is not None or origin.fragment:
        raise InvalidURL("Подключение Windows mTLS требует HTTPS-адрес без учётных данных и фрагмента.")
    method = request.method or ""
    if not _METHOD.fullmatch(method):
        raise RequestException("Некорректный метод запроса Windows mTLS.")
    if method == "HEAD":
        arguments = ["--head"]
    else:
        arguments = ["--request", method]
    arguments.extend(("--variable", "%FIAA_REQUEST_URL", "--expand-url", "{{FIAA_REQUEST_URL}}"))
    variables = {"FIAA_REQUEST_URL": url}
    for index, (name, value) in enumerate(request.headers.items()):
        if name.lower() in {"accept-encoding", "host", "content-length", "transfer-encoding"}:
            continue
        header_value = value.decode("latin-1") if isinstance(value, bytes) else value
        if not _HEADER_NAME.fullmatch(name) or not _HEADER_VALUE.fullmatch(header_value):
            raise RequestException("Запрос Windows mTLS содержит некорректный заголовок.")
        variable_name = f"FIAA_REQUEST_HEADER_{index}"
        variables[variable_name] = f"{name}: {header_value}" if header_value else f"{name};"
        arguments.extend(("--variable", f"%{variable_name}", "--expand-header", "{{" + variable_name + "}}"))
    body = request.body
    if isinstance(body, str):
        body = body.encode("utf-8")
    if body is not None:
        if not isinstance(body, bytes):
            raise RequestException("Windows mTLS ожидает готовое тело запроса.")
        arguments.extend(("--data-binary", "@-"))
    return arguments, variables, body


def _response_from_bytes(request: PreparedRequest, output: bytes) -> Response:
    """Заполняет штатный ответ requests заголовками и телом, возвращёнными Schannel."""
    while True:
        headers, marker, body = output.partition(b"\r\n\r\n")
        status_line, _, header_lines = headers.partition(b"\r\n")
        match = _HTTP_STATUS.fullmatch(status_line)
        if not marker or match is None:
            raise RequestException("Не удалось разобрать ответ сервера через Windows mTLS.")
        status = int(match[1])
        if 100 <= status < 200:
            output = body
            continue
        break
    response = Response()
    response.status_code = status
    response.reason = (match[2] or b"").decode("latin-1")
    response.headers = CaseInsensitiveDict(parse_headers(BytesIO(header_lines + b"\r\n\r\n")).items())
    response.encoding = get_encoding_from_headers(response.headers)
    response.url = request.url
    response.request = request
    response.raw = BytesIO(body)
    response._content = body
    return response


def _timeouts(timeout: float | tuple[float | None, float | None] | None) -> tuple[float, float]:
    """Переводит лимиты requests в подключение и общий срок выполнения curl."""
    if isinstance(timeout, tuple):
        connect, read = timeout
        return connect or 5.0, (connect or 5.0) + (read or 120.0)
    if timeout is None:
        return 5.0, 125.0
    return timeout, timeout


def _curl_request(
    request: PreparedRequest,
    identity: WindowsIdentity,
    timeout: float | tuple[float | None, float | None] | None,
) -> Response:
    """Отправляет запрос через Schannel с привязкой к корню проекта и сертификату Windows."""
    if not re.fullmatch(r"[0-9A-F]{40}", identity.thumbprint):
        raise SSLError("Некорректный отпечаток клиентского сертификата Windows.")
    connect, total = _timeouts(timeout)
    arguments, variables, body = _request_data(request)
    env = {"CURL_SSL_BACKEND": "schannel", **variables}
    if system_root := os.environ.get("SystemRoot"):
        env["SystemRoot"] = system_root
    try:
        with TemporaryDirectory() as temp:
            ca_path = Path(temp) / "financial-ai-ca.crt"
            ca_path.write_text(identity.ca_pem, encoding="ascii")
            command = [
                str(windows_system_binary("curl.exe")),
                "-q",
                "--silent",
                "--show-error",
                "--globoff",
                "--noproxy",
                "*",
                "--proto",
                "=https",
                "--tlsv1.3",
                "--http1.1",
                "--include",
                "--compressed",
                "--ssl-revoke-best-effort",
                "--cacert",
                str(ca_path),
                "--cert",
                rf"CurrentUser\MY\{identity.thumbprint}",
                "--connect-timeout",
                str(connect),
                "--max-time",
                str(total),
                *arguments,
            ]
            result = subprocess.run(
                command,
                input=body or b"",
                capture_output=True,
                env=env,
                timeout=total + 2,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
    except subprocess.TimeoutExpired as exc:
        raise Timeout("Истекло время ожидания ответа Windows mTLS.") from exc
    except (OSError, EnrollmentError) as exc:
        raise ConnectionError("Не удалось запустить защищённое соединение Windows mTLS.") from exc
    if result.returncode == 28:
        raise Timeout("Истекло время ожидания ответа Windows mTLS.")
    if result.returncode in {35, 51, 56, 58, 60, 77, 82, 83, 90, 91, 98}:
        raise SSLError("Не удалось подтвердить доверие TLS или использовать сертификат Windows.")
    if result.returncode == 2 and b"--variable" in result.stderr and b"unknown" in result.stderr:
        raise ConnectionError("Для Windows mTLS требуется системный curl версии 8.3.0 или новее.")
    if result.returncode:
        raise ConnectionError("Не удалось выполнить запрос через Windows mTLS.")
    response = _response_from_bytes(request, result.stdout)
    if response.is_redirect:
        response.close()
        raise TooManyRedirects("Сервер запросил перенаправление защищённого запроса Windows mTLS.")
    return response


def _has_valid_cert(cert: Any) -> bool:
    """Проверяет, что клиентский сертификат задан непустой строкой или парой непустых путей."""
    if isinstance(cert, str):
        return bool(cert.strip())
    if isinstance(cert, (tuple, list)):
        return len(cert) == 2 and all(isinstance(part, str) and bool(part.strip()) for part in cert)
    return False


class WindowsMtlsSession(requests.Session):
    """Сохраняет вход через PEM для профиля, где ещё отсутствует удостоверение Windows."""

    def __init__(
        self,
        identity_provider: Callable[[], WindowsIdentity | None] = get_active_windows_identity,
        *,
        require_mtls: bool = True,
    ) -> None:
        """Привязывает выбор сертификата к состоянию профиля или текущей операции."""
        super().__init__()
        self._identity_provider = identity_provider
        self._require_mtls = require_mtls

    def send(self, request: PreparedRequest, **kwargs: Any) -> Response:
        """Передаёт активное удостоверение нативному транспорту, обрабатывает ошибки как requests."""
        try:
            identity = self._identity_provider()
        except EnrollmentError as exc:
            raise SSLError(str(exc)) from exc
        if identity is None:
            origin = urlsplit(request.url or "")
            if origin.scheme != "https" or not origin.hostname or origin.username is not None or origin.fragment:
                raise InvalidURL("Подключение mTLS требует HTTPS-адрес без учётных данных и фрагмента.")
            effective_verify = kwargs["verify"] if "verify" in kwargs else self.verify
            if not effective_verify:
                raise SSLError("Проверка TLS-сертификата сервера не может быть отключена.")
            effective_cert = kwargs["cert"] if "cert" in kwargs else self.cert
            if self._require_mtls and not _has_valid_cert(effective_cert):
                raise SSLError("Клиентский сертификат mTLS не настроен.")
            return super().send(request, **kwargs)
        response = _curl_request(request, identity, kwargs.get("timeout"))
        response.connection = self
        return response


def configure_mtls(
    session: requests.Session,
    ca_cert_path: str | None = None,
    client_cert_path: str | None = None,
    client_key_path: str | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Настраивает доверенный корень и файловую пару mTLS при наличии обоих файлов."""
    from .certificates import (
        export_windows_cert_to_cache,
        find_certificate_file,
        find_client_cert_in_windows_store,
        find_root_ca_in_windows_store,
    )

    ca = find_certificate_file(ca_cert_path, "CA_CERT_PATH", ("ca.crt",))
    if not ca and (root := find_root_ca_in_windows_store()):
        ca = export_windows_cert_to_cache(root[0], "windows_remote_root_ca.crt")
    cert = find_certificate_file(client_cert_path)
    if not cert and (client := find_client_cert_in_windows_store()):
        cert = export_windows_cert_to_cache(client[0], "windows_remote_admin_client.crt")
    key = find_certificate_file(client_key_path, "ADMIN_CLIENT_KEY_PATH", ("admin_client.key",))
    if ca:
        session.verify = ca
    if cert and key:
        session.cert = (cert, key)
    return ca, cert, key
