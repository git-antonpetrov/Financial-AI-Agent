"""Открытые данные удостоверения и ошибки регистрации."""

from dataclasses import dataclass


class EnrollmentError(RuntimeError):
    """Сообщает безопасную для интерфейса ошибку регистрации."""


@dataclass(frozen=True, slots=True)
class WindowsIdentity:
    """Хранит отпечаток удостоверения, его открытый сертификат и доверенный корень."""

    thumbprint: str
    certificate_pem: str
    ca_pem: str
    expires_at: str
