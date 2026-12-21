"""Определяет ошибки удалённых операций."""


class RemoteClientError(Exception):
    """Базовое исключение для ошибок связи с удаленным сервером."""


class AuthenticationError(RemoteClientError):
    """Исключение при ошибке аутентификации (неверный пароль, 2FA код или сессия)."""


class SessionExpiredError(RemoteClientError):
    """Исключение, когда сессия администратора окончательно истекла и требуется повторный вход."""
