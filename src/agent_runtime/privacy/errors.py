"""Определяет иерархию безопасных исключений подсистемы защиты персональных данных и секретов."""

from __future__ import annotations


class PrivacyError(Exception):
    """Обозначает базовую ошибку подсистемы защиты данных без раскрытия сырых значений."""

    default_code = "privacy_error"
    default_safe_message = "Ошибка обработки защищаемых данных."

    def __init__(
        self,
        safe_message: str | None = None,
        *,
        code: str | None = None,
    ) -> None:
        """Инициализирует исключение с безопасным текстом и машиночитаемым кодом.

        Аргументы:
            safe_message: Сообщение без сырых персональных данных и секретов.
            code: Машиночитаемый код ошибки.
        """
        resolved_code = (code or self.default_code).strip() or self.default_code
        resolved_message = (safe_message or self.default_safe_message).strip() or self.default_safe_message
        super().__init__(resolved_message)
        self.code = resolved_code
        self.safe_message = resolved_message

    def __str__(self) -> str:
        """Возвращает только безопасное сообщение без сырых персональных данных и секретов."""
        return self.safe_message


class PrivacyAuthSecretInputError(PrivacyError):
    """Обозначает отклонение пользовательского ввода с секретами или данными аутентификации."""

    default_code = "privacy_auth_secret_input"
    default_safe_message = (
        "Запрос содержит секретные или аутентификационные данные и не может быть передан модели."
    )


class PrivacyEgressViolationError(PrivacyError):
    """Обозначает блокировку передачи незащищённых персональных или финансовых данных во внешний контур."""

    default_code = "privacy_egress_violation"
    default_safe_message = "Обнаружена попытка передачи незащищённых данных за пределы доверенного контура."


class PrivacyKeyError(PrivacyError):
    """Обозначает ошибку получения, формата или проверки криптографического ключа защиты данных."""

    default_code = "privacy_key_error"
    default_safe_message = "Ошибка инициализации или проверки криптографического ключа защиты данных."


class PrivacyBindingError(PrivacyError):
    """Обозначает нарушение криптографической привязки операции к защищённым параметрам."""

    default_code = "privacy_binding_error"
    default_safe_message = "Нарушена привязка подтверждаемой операции к защищённым реквизитам."


class PrivacyStorageError(PrivacyError):
    """Обозначает сбой изолированного хранилища соответствий защищаемых данных."""

    default_code = "privacy_storage_error"
    default_safe_message = "Ошибка защищённого хранилища соответствий персональных данных."
