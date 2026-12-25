"""Привязывает защищённые запросы и обновление токенов к сеансу входа."""

import threading
from typing import Any

import requests

from ..security.mtls import WindowsMtlsSession, configure_mtls
from .errors import RemoteClientError, SessionExpiredError


class RemoteTransport:
    """Передаёт запросы в пределах одного поколения сессии."""

    def __init__(
        self,
        server_url: str | None = None,
        ca_cert_path: str | None = None,
        client_cert_path: str | None = None,
        client_key_path: str | None = None,
    ) -> None:
        """Создаёт транспорт и пустое состояние сеанса."""
        self.server_url = server_url.rstrip("/") if server_url else ""
        self.access_token: str | None = None
        self.refresh_token: str | None = None
        self.username: str | None = None
        self.role: str | None = None

        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._authenticated_server_url: str | None = None
        self._session_generation = 0

        self.session = WindowsMtlsSession()
        self.ca_cert_path, self.client_cert_path, self.client_key_path = configure_mtls(
            self.session, ca_cert_path, client_cert_path, client_key_path
        )

    def upload_credentials(self) -> tuple[str, str]:
        """Возвращает согласованный адрес и токен активного входа для задания."""
        with self._lock:
            url = self._authenticated_server_url
            token = self.access_token
            if not url or not url.startswith("https://") or not token:
                raise SessionExpiredError("Требуется вход по HTTPS")
            return url, token

    def _clear_session(self) -> None:
        """Сбрасывает данные входа под блокировкой сеанса."""
        self._authenticated_server_url = None
        self._session_generation += 1
        self.access_token = None
        self.refresh_token = None
        self.username = None
        self.role = None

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

    def _refresh_bound_session(
        self,
        session: requests.Session,
        server_url: str,
        previous_access_token: str,
        generation: int,
    ) -> str:
        """Обновляет токен на том же защищённом соединении, не переключая активную сессию."""
        error = "Войди снова с паролем и кодом 2FA."
        with self._refresh_lock:
            with self._lock:
                if self._session_generation != generation:
                    raise SessionExpiredError(error)
                if self._authenticated_server_url != server_url or not self.access_token or not self.refresh_token:
                    raise SessionExpiredError(error)
                if self.access_token != previous_access_token:
                    return self.access_token
                refresh_token = self.refresh_token
            data = self._post_refresh(session, server_url, refresh_token)
            with self._lock:
                if self._session_generation != generation:
                    raise SessionExpiredError(error)
                if self._authenticated_server_url != server_url or self.refresh_token != refresh_token:
                    raise SessionExpiredError(error)
                if data is None:
                    self._clear_session()
                    raise SessionExpiredError(error)
                self.access_token = data["access_token"]
                if data.get("refresh_token"):
                    self.refresh_token = data["refresh_token"]
                return data["access_token"]

    def request(
        self, method: str, path: str, *, expected_generation: int | None = None, **kwargs: Any
    ) -> requests.Response:
        """Сверяет владельца сеанса до использования ответа и при обновлении токена."""
        with self._lock:
            url, token = self._authenticated_server_url, self.access_token
            generation = self._session_generation
        if expected_generation is not None and generation != expected_generation:
            raise SessionExpiredError("Сеанс изменился")
        if not token or not url or not url.startswith("https://"):
            raise SessionExpiredError("Требуется вход по HTTPS")
        for attempt in range(2):
            response = self.session.request(
                method,
                url + path,
                **kwargs,
                headers={"Authorization": f"Bearer {token}"},
                timeout=12.0,
                allow_redirects=False,
            )
            with self._lock:
                if self._session_generation != generation or not self.access_token:
                    response.close()
                    raise RemoteClientError("Сеанс изменился")
            if response.status_code == 401:
                response.close()
                if not attempt:
                    token = self._refresh_bound_session(self.session, url, token, generation)
                    continue
                with self._lock:
                    if self._session_generation == generation:
                        self._clear_session()
                raise SessionExpiredError("Сеанс истёк")
            if 200 <= response.status_code < 300:
                return response
            try:
                response.raise_for_status()
                raise RemoteClientError("Недопустимый ответ сервера")
            finally:
                response.close()
        raise SessionExpiredError("Сеанс истёк")
