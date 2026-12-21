"""Проверяет политику mTLS и выбирает системный транспорт."""

from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

import requests
from requests import PreparedRequest, Response
from requests.exceptions import InvalidURL, SSLError

from ..platforms import security as platform
from .identity import EnrollmentError, WindowsIdentity, get_active_windows_identity


def _has_valid_cert(cert: Any) -> bool:
    """Проверяет, что клиентский сертификат задан непустой строкой или парой непустых путей."""
    if isinstance(cert, str):
        return bool(cert.strip())
    if isinstance(cert, (tuple, list)):
        return len(cert) == 2 and all(isinstance(part, str) and bool(part.strip()) for part in cert)
    return False


class WindowsMtlsSession(requests.Session):
    """Требует зарегистрированное аппаратное удостоверение для клиентского mTLS."""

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
            if self._require_mtls:
                info = platform.capabilities()
                if not info["supported"]:
                    raise SSLError(str(info["reason"]))
                raise SSLError("Для mTLS зарегистрируй сертификат устройства с аппаратным ключом TPM.")
            # Открытый HTTPS не передаёт файловые учётные данные даже при наличии старых настроек.
            kwargs["cert"] = None
            return super().send(request, **kwargs)
        response = platform.send(request, identity, kwargs.get("timeout"))
        response.connection = self
        return response


def configure_mtls(
    session: requests.Session,
    ca_cert_path: str | None = None,
    client_cert_path: str | None = None,
    client_key_path: str | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Настраивает доверенный корень и возвращает прежние пути только для диагностики."""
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
    return ca, cert, key
