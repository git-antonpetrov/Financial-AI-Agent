"""Подписывает запросы зарегистрированным ключом Windows."""

from ...security.credentials import WindowsIdentity
from .keys import sign_with_windows_identity


class WindowsStoreSigningBridge:
    """Использует сертификат из той же записи Windows, которая предъявляется в mTLS."""

    def __init__(self, identity: WindowsIdentity) -> None:
        """Сохраняет удостоверение на время операции."""
        self._identity = identity

    def get_certificate_pem(self) -> str:
        """Возвращает открытый сертификат из состояния регистрации."""
        return self._identity.certificate_pem

    def sign_digest(self, canonical_bytes: bytes, scheme: str = "PSS") -> str:
        """Подписывает канонические байты закрытым ключом Windows через RSA-PSS."""
        if scheme != "PSS":
            raise ValueError("Удостоверение Windows поддерживает подпись RAG только через RSA-PSS.")
        return sign_with_windows_identity(self._identity, canonical_bytes)
