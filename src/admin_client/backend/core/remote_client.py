"""
Модуль доверенного сетевого клиента и управления сессией администратора (RemoteAdminClient / BFF Gateway).
Инкапсулирует защищенную связь с удаленным Admin Server через Caddy по mTLS,
автоматическую ротацию токенов (Refresh Token Rotation), управление учетными записями и сессией.
Исключает утечку секретов, mTLS-протоколов и бизнес-логики во фронтенд.
"""

import os
import threading
from typing import Any
from urllib.parse import urlsplit

import requests

try:
    from src.admin_client.backend.core.crypto.windows_enrollment import (
        EnrollmentError,
        WindowsIdentity,
        get_active_windows_identity,
    )
    from src.admin_client.backend.core.crypto.windows_mtls import WindowsMtlsSession
except ImportError:
    from core.crypto.windows_enrollment import EnrollmentError, WindowsIdentity, get_active_windows_identity
    from core.crypto.windows_mtls import WindowsMtlsSession

try:
    from src.admin_client.backend.core.crypto.cert_validator import (
        export_windows_cert_to_cache,
        find_certificate_file,
        find_client_cert_in_windows_store,
        find_root_ca_in_windows_store,
    )
except ImportError:
    try:
        from core.crypto.cert_validator import (
            export_windows_cert_to_cache,
            find_certificate_file,
            find_client_cert_in_windows_store,
            find_root_ca_in_windows_store,
        )
    except ImportError:
        find_root_ca_in_windows_store = None
        find_client_cert_in_windows_store = None
        export_windows_cert_to_cache = None
        find_certificate_file = None


class RemoteClientError(Exception):
    """Базовое исключение для ошибок связи с удаленным сервером."""


class AuthenticationError(RemoteClientError):
    """Исключение при ошибке аутентификации (неверный пароль, 2FA код или сессия)."""


class SessionExpiredError(RemoteClientError):
    """Исключение, когда сессия администратора окончательно истекла и требуется повторный вход."""


class RemoteAdminClient:
    """
    Единый доверенный клиент управления взаимодействием с сервером финансового агента (BFF).
    Хранит сессию в оперативной памяти процесса Python, автоматически применяет сертификаты mTLS
    из Windows Certificate Store / диска и прозрачно обновляет токены доступа.
    """

    def __init__(
        self,
        server_url: str | None = None,
        ca_cert_path: str | None = None,
        client_cert_path: str | None = None,
        client_key_path: str | None = None,
    ):
        self.server_url = server_url.rstrip("/") if server_url else ""
        self.access_token: str | None = None
        self.refresh_token: str | None = None
        self.username: str | None = None
        self.role: str | None = None

        self.ca_cert_path = ca_cert_path
        self.client_cert_path = client_cert_path
        self.client_key_path = client_key_path

        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._authenticated_server_url: str | None = None
        self._session_generation = 0
        self._contentai_cache: dict[str, Any] | None = None

        self.session = WindowsMtlsSession()
        self.configure_mtls(ca_cert_path, client_cert_path, client_key_path)

    def configure_mtls(
        self,
        ca_cert_path: str | None = None,
        client_cert_path: str | None = None,
        client_key_path: str | None = None,
    ) -> None:
        """
        Настраивает взаимную аутентификацию TLS (mTLS) на сессии requests.
        Ищет сертификаты в переданных путях, переменных окружения и Windows Certificate Store.
        """
        # 1. Поиск Root CA
        resolved_ca = ca_cert_path or self.ca_cert_path or os.getenv("CA_CERT_PATH")
        if not resolved_ca or not os.path.exists(resolved_ca):
            if find_certificate_file:
                found_ca = find_certificate_file(
                    custom_path=resolved_ca,
                    env_var="CA_CERT_PATH",
                    default_filenames=("ca.crt",),
                )
                if found_ca:
                    resolved_ca = found_ca

        if (
            (not resolved_ca or not os.path.exists(resolved_ca))
            and find_root_ca_in_windows_store
            and export_windows_cert_to_cache
        ):
            win_ca = find_root_ca_in_windows_store()
            if win_ca:
                resolved_ca = export_windows_cert_to_cache(win_ca[0], "windows_remote_root_ca.crt")

        if resolved_ca and os.path.exists(resolved_ca):
            self.ca_cert_path = resolved_ca
            self.session.verify = resolved_ca

        # 2. Поиск клиентского сертификата
        resolved_cert = client_cert_path or self.client_cert_path or os.getenv("ADMIN_CLIENT_CERT_PATH")
        if not resolved_cert or not os.path.exists(resolved_cert):
            if find_certificate_file:
                found_cert = find_certificate_file(
                    custom_path=resolved_cert,
                    env_var="ADMIN_CLIENT_CERT_PATH",
                    default_filenames=("admin_client.crt",),
                )
                if found_cert:
                    resolved_cert = found_cert

        if (
            (not resolved_cert or not os.path.exists(resolved_cert))
            and find_client_cert_in_windows_store
            and export_windows_cert_to_cache
        ):
            win_client = find_client_cert_in_windows_store()
            if win_client:
                resolved_cert = export_windows_cert_to_cache(win_client[0], "windows_remote_admin_client.crt")

        if resolved_cert and os.path.exists(resolved_cert):
            self.client_cert_path = resolved_cert

        # 3. Поиск закрытого ключа клиента
        resolved_key = client_key_path or self.client_key_path or os.getenv("ADMIN_CLIENT_KEY_PATH")
        if not resolved_key or not os.path.exists(resolved_key):
            if find_certificate_file:
                found_key = find_certificate_file(
                    custom_path=resolved_key,
                    env_var="ADMIN_CLIENT_KEY_PATH",
                    default_filenames=("admin_client.key",),
                )
                if found_key:
                    resolved_key = found_key

        if resolved_key and os.path.exists(resolved_key):
            self.client_key_path = resolved_key

        # Монтирование пары mTLS в сессию
        if self.client_cert_path and self.client_key_path:
            self.session.cert = (self.client_cert_path, self.client_key_path)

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
        self.server_url = login_url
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

        try:
            resp = self.session.post(endpoint, data=form_data, headers=headers, timeout=15.0)
        except requests.exceptions.SSLError as e:
            raise AuthenticationError(f"Ошибка TLS/mTLS рукопожатия с сервером: {e}")
        except requests.exceptions.RequestException as e:
            raise AuthenticationError(f"Ошибка сетевого соединения с сервером {login_url}: {e}")

        if resp.status_code == 200:
            data = resp.json()
            with self._lock:
                self.server_url = login_url
                self._authenticated_server_url = login_url
                self._session_generation += 1
                self.access_token = data.get("access_token")
                self.refresh_token = data.get("refresh_token")
                self.username = username
                self.role = data.get("role", "admin")
                self._contentai_cache = None
            return {
                "status": "ok",
                "username": self.username,
                "role": self.role,
                "server_url": login_url,
            }

        # Обработка статусных ошибок
        err_msg = "Ошибка аутентификации"
        try:
            detail = resp.json().get("detail", "")
            if detail == "2FA code required":
                err_msg = "errorEmptyOtp"
            elif detail == "Invalid 2FA TOTP code":
                err_msg = "errorBadOtp"
            elif "already been used" in str(detail):
                err_msg = "errorOtpReused"
            elif detail:
                err_msg = str(detail)
        except Exception:
            err_msg = f"HTTP {resp.status_code}: {resp.text}"

        raise AuthenticationError(err_msg)

    @staticmethod
    def _post_refresh(session: requests.Session, server_url: str, token: str) -> dict[str, Any] | None:
        """Обновляет токены через переданное удостоверение и сервер."""
        resp = session.post(
            f"{server_url}/api/auth/refresh", json={"refresh_token": token}, timeout=10.0, allow_redirects=False
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        return data if isinstance(data, dict) and isinstance(data.get("access_token"), str) else None

    def refresh_session(self) -> bool:
        """Выполняет прозрачную ротацию токенов через удалённый сервер."""
        with self._refresh_lock:
            with self._lock:
                cur_refresh = self.refresh_token
                cur_url = self._authenticated_server_url or self.server_url
            if not cur_refresh or not cur_url:
                return False
            try:
                data = self._post_refresh(self.session, cur_url, cur_refresh)
            except Exception:
                data = None
            if data is not None:
                with self._lock:
                    if self.refresh_token != cur_refresh:
                        return False
                    self.access_token = data["access_token"]
                    if data.get("refresh_token"):
                        self.refresh_token = data["refresh_token"]
                return True
        self.logout()
        return False

    def _refresh_bound_session(
        self, session: requests.Session, server_url: str, previous_access_token: str,
        generation: int | None = None,
    ) -> str:
        """Обновляет токен на том же защищённом соединении, не переключая активную сессию."""
        error = "Войди снова с паролем и кодом 2FA."
        with self._refresh_lock:
            with self._lock:
                if generation is not None and self._session_generation != generation:
                    raise SessionExpiredError(error)
                if self._authenticated_server_url != server_url or not self.access_token or not self.refresh_token:
                    raise SessionExpiredError(error)
                if self.access_token != previous_access_token:
                    return self.access_token
                refresh_token = self.refresh_token
            data = self._post_refresh(session, server_url, refresh_token)
            if data is None:
                raise SessionExpiredError(error)
            with self._lock:
                if self._authenticated_server_url != server_url or self.refresh_token != refresh_token:
                    raise SessionExpiredError(error)
                self.access_token = data["access_token"]
                if data.get("refresh_token"):
                    self.refresh_token = data["refresh_token"]
                return data["access_token"]

    def renew_device_certificate(self, identity: WindowsIdentity, csr_pem: str, proof: str) -> tuple[str, str]:
        """Отправляет CSR и доказательство владения прежним ключом через Schannel и сессию администратора."""
        with self._lock:
            server_url, token = self._authenticated_server_url, self.access_token
        if not server_url or not token or not server_url.startswith("https://"):
            raise SessionExpiredError("Войди на сервер по HTTPS с паролем и кодом 2FA, чтобы продлить сертификат.")

        endpoint = f"{server_url}/api/auth/device-certificate/renew"
        body = {"csr_pem": csr_pem, "proof": proof}
        try:
            with WindowsMtlsSession(lambda: identity) as session:
                response = session.post(endpoint, json=body, headers={"Authorization": f"Bearer {token}"}, timeout=15.0)
                if response.status_code == 401:
                    token = self._refresh_bound_session(session, server_url, token)
                    response = session.post(
                        endpoint, json=body, headers={"Authorization": f"Bearer {token}"}, timeout=15.0,
                    )
            if response.status_code == 401:
                raise SessionExpiredError("Войди снова с паролем и кодом 2FA, чтобы продлить сертификат.")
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

    def logout(self) -> None:
        """Аннулирует активную сессию администратора."""
        with self._lock:
            token = self.access_token
            r_token = self.refresh_token
            url = self._authenticated_server_url or self.server_url
            self._authenticated_server_url = None
            self._session_generation += 1
            self.access_token = None
            self.refresh_token = None
            self.username = None
            self.role = None
            self._contentai_cache = None

        if token and r_token and url:
            try:
                self.session.post(
                    f"{url}/api/auth/logout",
                    headers={"Authorization": f"Bearer {token}"},
                    json={"refresh_token": r_token},
                    timeout=5.0,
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
        )
        if not resp.ok:
            raise AuthenticationError(f"Ошибка генерации 2FA: {resp.text}")
        return resp.json()

    def request(self, method: str, path: str, auto_refresh: bool = True, **kwargs) -> requests.Response:
        """
        Выполняет авторизованный запрос к удаленному серверу по mTLS
        с прозрачным обновлением токена доступа при ошибке 401.
        """
        if not self.server_url:
            raise RemoteClientError("Целевой сервер не настроен")

        url = f"{self.server_url}/{path.lstrip('/')}"

        headers = kwargs.pop("headers", {}) or {}
        with self._lock:
            if self.access_token and "Authorization" not in headers:
                headers["Authorization"] = f"Bearer {self.access_token}"

        kwargs["headers"] = headers
        if "timeout" not in kwargs:
            kwargs["timeout"] = 30.0

        resp = self.session.request(method, url, **kwargs)

        # Обработка истечения срока токена (401)
        if resp.status_code == 401 and auto_refresh and self.refresh_token:
            refreshed = self.refresh_session()
            if refreshed:
                # Повторяет запрос с новым токеном
                with self._lock:
                    headers["Authorization"] = f"Bearer {self.access_token}"
                kwargs["headers"] = headers
                resp = self.session.request(method, url, **kwargs)
            else:
                raise SessionExpiredError("Срок действия сессии администратора истек")

        return resp

    def read_dashboard(
        self, path: str, params: dict[str, int | str] | None = None, search: str | None = None,
    ) -> dict:
        """Читает фиксированный отчёт по адресу входа и отбрасывает ответ после смены сеанса."""
        if search is not None and path == "/api/documents":
            path += "/search"
        elif search is not None or path not in {"/api/monitoring", "/api/documents", "/api/documents/history"}:
            raise ValueError("Неизвестный отчёт")
        with self._lock:
            url, token = self._authenticated_server_url, self.access_token
            generation = self._session_generation
        if not token or not url or not url.startswith("https://"):
            raise SessionExpiredError("Требуется вход по HTTPS")
        for attempt in range(2):
            response = self.session.request(
                "GET" if search is None else "POST", url + path,
                params=params, json=None if search is None else {"q": search},
                headers={"Authorization": f"Bearer {token}"},
                timeout=12.0, allow_redirects=False,
            )
            with self._lock:
                if self._session_generation != generation or not self.access_token:
                    raise RemoteClientError("Сеанс изменился")
            if response.status_code == 401 and not attempt:
                token = self._refresh_bound_session(self.session, url, token, generation)
                continue
            response.raise_for_status()
            if response.status_code == 200:
                report = response.json()
                if isinstance(report, dict):
                    return report
            break
        raise RemoteClientError("Сервер не вернул отчёт")

    # --- МЕТОДЫ УПРАВЛЕНИЯ АГЕНТАМИ ---

    def get_agents(self) -> list[dict[str, Any]]:
        """Возвращает список всех зарегистрированных агентов системы."""
        resp = self.request("GET", "/api/agents")
        resp.raise_for_status()
        return resp.json()

    def suspend_agent(self, agent_name: str) -> dict[str, Any]:
        """Приостанавливает операции указанного агента."""
        resp = self.request("POST", f"/api/agents/{agent_name}/suspend")
        resp.raise_for_status()
        return resp.json()

    def reactivate_agent(self, agent_name: str) -> dict[str, Any]:
        """Возобновляет работу приостановленного агента."""
        resp = self.request("POST", f"/api/agents/{agent_name}/reactivate")
        resp.raise_for_status()
        return resp.json()

    def revoke_agent(self, agent_name: str, kid: str | None = None, reason: str = "Compromised") -> dict[str, Any]:
        """Отзывает криптографический ключ агента (Instant Revocation)."""
        resp = self.request(
            "POST",
            f"/api/agents/{agent_name}/revoke",
            json={"agent_name": agent_name, "kid": kid, "reason": reason},
        )
        resp.raise_for_status()
        return resp.json()

    # --- МЕТОДЫ УПРАВЛЕНИЯ ЗАЯВКАМИ НА ДОКУМЕНТЫ ---

    def get_agent_requests(self) -> list[dict[str, Any]]:
        """Возвращает список заявок на нормативные документы от агентов."""
        resp = self.request("GET", "/api/agent-requests")
        resp.raise_for_status()
        return resp.json()

    def approve_agent_requests(self, request_ids: list[int]) -> dict[str, Any]:
        """Одобряет выбранные заявки агентов на документы."""
        resp = self.request("POST", "/api/agent-requests/approve", json={"request_ids": request_ids})
        resp.raise_for_status()
        return resp.json()

    def reject_agent_requests(self, request_ids: list[int]) -> dict[str, Any]:
        """Отклоняет выбранные заявки агентов."""
        resp = self.request("POST", "/api/agent-requests/reject", json={"request_ids": request_ids})
        resp.raise_for_status()
        return resp.json()

    # --- МЕТОДЫ КОНФИГУРАЦИИ RAG ---

    def get_contentai_config(self) -> dict[str, Any]:
        """
        Безопасно запрашивает учетные данные сервиса Content AI (OCR) с сервера.
        Кэширует конфигурацию в памяти бэкенда, не передавая ее во фронтенд.
        """
        if self._contentai_cache:
            return self._contentai_cache

        resp = self.request("GET", "/api/config/contentai")
        resp.raise_for_status()
        cfg = resp.json()
        with self._lock:
            self._contentai_cache = cfg
        return cfg

    # --- МЕТОДЫ УПРАВЛЕНИЯ КЛЮЧАМИ АГЕНТОВ ---

    def get_agent_keys(self, agent_name: str) -> list[dict[str, Any]]:
        """Возвращает историю и текущее состояние публичных ключей агента."""
        resp = self.request("GET", f"/api/agents/{agent_name}/keys")
        resp.raise_for_status()
        return resp.json()

    def rotate_agent_key(self, agent_name: str, new_public_key: str, ttl_days: int = 90) -> dict[str, Any]:
        """Выполняет принудительную ротацию публичного ключа агента."""
        resp = self.request(
            "POST",
            f"/api/agents/{agent_name}/rotate",
            json={
                "agent_name": agent_name,
                "new_public_key": new_public_key,
                "ttl_days": ttl_days,
            },
        )
        resp.raise_for_status()
        return resp.json()

    # --- МЕТОДЫ АУДИТА И КРИПТОГРАФИЧЕСКОГО КОНТРОЛЯ ЦЕЛОСТНОСТИ ---

    def get_audit_logs(
        self,
        limit: int = 50,
        offset: int = 0,
        actor: str | None = None,
        action: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        """Возвращает страницу записей неизменяемого журнала аудита."""
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if actor:
            params["actor"] = actor
        if action:
            params["action"] = action
        if status:
            params["status"] = status
        resp = self.request("GET", "/api/audit/logs", params=params)
        resp.raise_for_status()
        return resp.json()

    def verify_audit_log(self) -> dict[str, Any]:
        """Криптографически проверяет целостность всей цепочки хешей журнала аудита (Audit Trail Hash-Chain)."""
        resp = self.request("GET", "/api/audit/verify")
        resp.raise_for_status()
        return resp.json()

    def get_audit_summary(self) -> dict[str, Any]:
        """Возвращает сводную статистику по журналу аудита и статусу целостности."""
        resp = self.request("GET", "/api/audit/summary")
        resp.raise_for_status()
        return resp.json()

    # --- СТАТУС ВЗАИМНОГО TLS (mTLS) ---

    def probe_mtls(self) -> bool | None:
        """Проверяет mTLS на сервере текущего входа и отличает отказ в доверии от недоступности."""
        with self._lock:
            server_url = self._authenticated_server_url
            if not self.access_token or not server_url:
                raise SessionExpiredError("Session expired")
        try:
            address = urlsplit(server_url)
            if address.scheme != "https" or not address.hostname or address.username is not None:
                return None
            if address.query or address.fragment:
                return None
            # Использует прежний транспорт Schannel/PEM без Bearer, cookie, netrc и обновления токенов.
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
            if not self.access_token or self._authenticated_server_url != server_url:
                raise SessionExpiredError("Session expired")
        return isinstance(data, dict) and data.get("verified") is True

    def get_mtls_status(self) -> dict[str, Any]:
        """Возвращает информацию о текущем статусе mTLS сессии и настроенных сертификатах."""
        windows_identity = self._get_windows_identity_status()
        return {
            "server_url": self.server_url,
            "mtls_configured": bool(windows_identity or self.session.cert),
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
            return get_active_windows_identity()
        except EnrollmentError:
            return None
