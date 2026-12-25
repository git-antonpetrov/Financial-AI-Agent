"""Управляет авторизацией, регистрацией 2FA и удостоверением сеанса."""

import os
from typing import Any
from urllib.parse import urlsplit

import requests

from ..platforms import security as platform
from ..security.identity import EnrollmentError, WindowsIdentity, get_active_windows_identity
from ..security.mtls import WindowsMtlsSession
from .errors import AuthenticationError, RemoteClientError, SessionExpiredError
from .transport import RemoteTransport


class RemoteAdminClient(RemoteTransport):
    """Поддерживает авторизованный сеанс администратора."""

    @staticmethod
    def _normalize_server_url(server_url: str) -> str:
        """Нормализует адрес сервера для входа и последующих запросов."""
        url = server_url.strip()
        if not url.startswith("http://") and not url.startswith("https://"):
            url = "https://" + url
        return url.rstrip("/")

    def set_server_url(self, server_url: str) -> None:
        """Устанавливает форматированный адрес сервера."""
        self.server_url = self._normalize_server_url(server_url)

    def is_authenticated(self) -> bool:
        """Возвращает флаг наличия активного токена доступа."""
        with self._lock:
            return bool(self.access_token)

    def has_bound_server(self) -> bool:
        """Возвращает признак наличия активной сессии, привязанной к HTTPS-серверу входа."""
        with self._lock:
            return bool(self.access_token and self._authenticated_server_url)

    def public_identity(self) -> tuple[int, bool, str | None, str | None]:
        """Возвращает согласованную идентичность сеанса без токенов и сетевых вызовов."""
        with self._lock:
            return self._session_generation, bool(self.access_token), self.username, self.role

    def get_session_info(self) -> dict[str, Any]:
        """Возвращает текущую информацию о сессии для клиентского UI."""
        windows_identity = self._get_windows_identity_status()
        with self._lock:
            return {
                "is_authenticated": bool(self.access_token),
                "server_url": self.server_url,
                "username": self.username,
                "role": self.role,
                "has_ca_cert": bool(windows_identity or (self.ca_cert_path and os.path.exists(self.ca_cert_path))),
                "has_client_cert": bool(
                    windows_identity or (self.client_cert_path and os.path.exists(self.client_cert_path))
                ),
            }

    def login(
        self,
        server_url: str,
        username: str = "admin",
        password: str = "",
        otp_code: str = "",
        *,
        expected_generation: int | None = None,
    ) -> dict[str, Any]:
        """
        Выполняет вход администратора с валидацией пароля и 2FA TOTP.
        Сохраняет токены сессии в памяти процесса.
        """
        if not server_url:
            raise AuthenticationError("Не указан адрес сервера")
        if not password:
            raise AuthenticationError("Пароль не может быть пустым")

        login_url = self._normalize_server_url(server_url)
        with self._lock:
            generation = self._session_generation
            if expected_generation is not None and expected_generation != generation:
                raise SessionExpiredError("Session changed")
        endpoint = f"{login_url}/login"
        form_data = {
            "username": username,
            "password": password,
        }
        if otp_code.strip():
            form_data["otp_code"] = otp_code.strip()

        headers = {}
        if otp_code.strip():
            headers["X-OTP-Code"] = otp_code.strip()

        resp = self.session.post(endpoint, data=form_data, headers=headers, timeout=15.0, allow_redirects=False)
        if resp.status_code == 200:
            data = resp.json()
            access_token = data.get("access_token")
            refresh_token = data.get("refresh_token")
            raw_role = data.get("role")
            role = raw_role.strip() if isinstance(raw_role, str) and raw_role.strip() else None
            if role is None:
                role = self._fetch_role(login_url, access_token)
            if role is None:
                role = "admin"
            with self._lock:
                if generation != self._session_generation:
                    raise SessionExpiredError("Session changed")
                self.server_url = login_url
                self._authenticated_server_url = login_url
                self._session_generation += 1
                self.access_token = access_token
                self.refresh_token = refresh_token
                self.username = username
                self.role = role
            return {
                "status": "ok",
                "username": self.username,
                "role": self.role,
                "server_url": login_url,
            }

        self._raise_auth_error(resp)

    def _fetch_role(self, server_url: str, access_token: str | None) -> str | None:
        """Запрашивает каноническую роль пользователя через /api/auth/me при отсутствии поля role в /login."""
        if not isinstance(access_token, str) or not access_token:
            return None
        try:
            resp = self.session.get(
                f"{server_url}/api/auth/me",
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=10.0,
                allow_redirects=False,
            )
            if resp.status_code != 200:
                return None
            payload = resp.json()
        except (requests.RequestException, ValueError):
            return None
        role = payload.get("role") if isinstance(payload, dict) else None
        return role.strip() if isinstance(role, str) and role.strip() else None

    @staticmethod
    def _raise_auth_error(response: requests.Response, *, pairing: bool = False) -> None:
        """Сохраняет разрешённые причины отказа и скрывает тело ответа сервера."""
        if response.status_code == 429 or response.status_code >= 500:
            raise requests.HTTPError("Authentication request rejected", response=response)
        try:
            data = response.json()
        except ValueError:
            data = None
        detail = data.get("detail") if isinstance(data, dict) else None
        if response.status_code == 403:
            enrolled = (
                "2FA is already enrolled. Please log in using your authenticator code, "
                "or use a recovery setup token."
            )
            if pairing and detail == enrolled:
                raise AuthenticationError("already_enrolled")
            raise requests.HTTPError("Authentication request rejected", response=response)
        if isinstance(detail, str):
            if "already been used" in detail:
                raise AuthenticationError("errorOtpReused")
            codes = {
                "Incorrect username or password": "errorBadPassword",
                "2FA code required": "errorEmptyOtp",
                "Invalid 2FA TOTP code": "errorBadOtp",
            }
            if detail in codes:
                raise AuthenticationError(codes[detail])
        raise AuthenticationError("Authentication failed")

    def renew_device_certificate(self, identity: WindowsIdentity, csr_pem: str, proof: str) -> tuple[str, str]:
        """Отправляет CSR и доказательство владения прежним ключом через Schannel и сессию администратора."""
        with self._lock:
            server_url, token = self._authenticated_server_url, self.access_token
            generation = self._session_generation
        if not server_url or not token or not server_url.startswith("https://"):
            raise SessionExpiredError("Войди на сервер по HTTPS с паролем и кодом 2FA, чтобы продлить сертификат.")

        endpoint = f"{server_url}/api/auth/device-certificate/renew"
        body = {"csr_pem": csr_pem, "proof": proof}
        try:
            with WindowsMtlsSession(lambda: identity) as session:
                response = session.post(
                    endpoint,
                    json=body,
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=15.0,
                    allow_redirects=False,
                )
                if response.status_code == 401:
                    token = self._refresh_bound_session(session, server_url, token, generation)
                    response = session.post(
                        endpoint,
                        json=body,
                        headers={"Authorization": f"Bearer {token}"},
                        timeout=15.0,
                        allow_redirects=False,
                    )
            if response.status_code == 401:
                raise SessionExpiredError("Войди снова с паролем и кодом 2FA, чтобы продлить сертификат.")
            with self._lock:
                if self._session_generation != generation:
                    raise SessionExpiredError("Сеанс изменился")
            if response.status_code == 403:
                try:
                    denial = response.json()
                except ValueError:
                    denial = None
                if isinstance(denial, dict) and denial.get("detail") == "device_renewal_relogin_required":
                    raise SessionExpiredError("Войди снова с паролем и кодом 2FA, чтобы продлить сертификат.")
                raise RemoteClientError("Сервер отклонил продление сертификата. Проверь доступ рабочего места.")
            if response.status_code != 200:
                raise RemoteClientError("Сервер не завершил продление сертификата. Повтори попытку.")
            data = response.json()
            certificate_pem, issuer_pem = data["certificate_pem"], data["issuer_pem"]
            if not isinstance(certificate_pem, str) or not isinstance(issuer_pem, str):
                raise ValueError("invalid renewal response")
        except requests.exceptions.RequestException as exc:
            raise RemoteClientError("Не удалось соединиться с сервером для продления сертификата.") from exc
        except (KeyError, TypeError, ValueError) as exc:
            raise RemoteClientError("Сервер вернул некорректные данные для продления сертификата.") from exc
        return certificate_pem, issuer_pem

    def logout(self, *, expected_generation: int | None = None) -> None:
        """Аннулирует активную сессию администратора."""
        with self._lock:
            if expected_generation is not None and expected_generation != self._session_generation:
                raise SessionExpiredError("Session changed")
            token = self.access_token
            r_token = self.refresh_token
            url = self._authenticated_server_url or self.server_url
            self._clear_session()
        if token and r_token and url:
            try:
                self.session.post(
                    f"{url}/api/auth/logout",
                    headers={"Authorization": f"Bearer {token}"},
                    json={"refresh_token": r_token},
                    timeout=5.0,
                    allow_redirects=False,
                )
            except Exception:
                pass

    def pair_2fa(self, username: str, password: str) -> dict[str, Any]:
        """Запрашивает первичные параметры привязки 2FA (QR-код и Secret)."""
        if not self.server_url:
            raise AuthenticationError("Не указан адрес сервера")
        resp = self.session.post(
            f"{self.server_url}/api/auth/2fa/pair",
            json={"username": username, "password": password},
            timeout=10.0,
            allow_redirects=False,
        )
        if resp.status_code != 200:
            self._raise_auth_error(resp, pairing=True)
        return resp.json()

    def probe_mtls(self) -> bool | None:
        """Проверяет mTLS на сервере текущего входа и отличает отказ в доверии от недоступности."""
        with self._lock:
            generation = self._session_generation
            server_url = self._authenticated_server_url
            if not self.access_token or not server_url:
                raise SessionExpiredError("Session expired")
        try:
            address = urlsplit(server_url)
            if address.scheme != "https" or not address.hostname or address.username is not None:
                return None
            if address.query or address.fragment:
                return None
            # Проверяет Schannel без Bearer, cookie, netrc и обновления токенов.
            request = requests.Request("GET", f"{server_url}/api/auth/mtls/status").prepare()
            with self.session.send(request, timeout=4.0, allow_redirects=False) as response:
                if response.status_code in {401, 403}:
                    return False
                if response.status_code != 200:
                    return None
                data = response.json()
        except requests.exceptions.SSLError:
            return False
        except (OSError, ValueError):
            return None
        with self._lock:
            if not self.access_token or self._session_generation != generation:
                raise SessionExpiredError("Session expired")
        return isinstance(data, dict) and data.get("verified") is True

    def get_mtls_status(self) -> dict[str, Any]:
        """Возвращает информацию о текущем статусе mTLS сессии и настроенных сертификатах."""
        windows_identity = self._get_windows_identity_status()
        return {
            "server_url": self.server_url,
            "mtls_configured": windows_identity is not None,
            "ca_configured": bool(windows_identity or (self.session.verify and self.session.verify is not True)),
            "ca_cert_path": None if windows_identity else self.ca_cert_path,
            "client_cert_path": None if windows_identity else self.client_cert_path,
            "client_key_path": None if windows_identity else self.client_key_path,
            "windows_thumbprint": windows_identity.thumbprint if windows_identity else None,
            "authenticated": self.is_authenticated(),
            "username": self.username,
            "role": self.role,
        }

    @staticmethod
    def _get_windows_identity_status() -> WindowsIdentity | None:
        """Читает удостоверение для диагностики интерфейса, сохраняя отказ в транспорте."""
        try:
            identity = get_active_windows_identity()
            if identity is not None:
                platform.keys().check_key(identity.thumbprint)
            return identity
        except EnrollmentError:
            return None
