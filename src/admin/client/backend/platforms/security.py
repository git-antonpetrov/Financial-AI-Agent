"""Выбирает системные операции без загрузки чужих нативных зависимостей."""

import sys
from collections.abc import Callable, Generator
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any, Protocol

from cryptography import x509
from requests import PreparedRequest, Response
from requests.exceptions import SSLError

from ..security.credentials import EnrollmentError, WindowsIdentity


class Profile(Protocol):
    """Определяет расположение профиля и межпроцессную блокировку."""

    def state_path(self) -> Path:
        """Возвращает путь регистрации."""

    def mutation_lock(self, path: Path) -> AbstractContextManager[None]:
        """Исключает одновременное обновление из нескольких процессов."""


class KeyStore(Protocol):
    """Ограничивает операции с ключом регистрации."""

    def create_request(self, subject: str) -> str:
        """Создаёт аппаратный ключ и возвращает публичный запрос."""

    def install_certificate(self, certificate: x509.Certificate, thumbprint: str) -> None:
        """Привязывает сертификат к ранее созданному ключу."""

    def link_renewed_certificate(self, certificate: x509.Certificate, thumbprint: str) -> None:
        """Устанавливает сертификат нового срока действия."""

    def check_key(self, thumbprint: str) -> None:
        """Проверяет доступность неэкспортируемого ключа."""

    def sign_with_windows_identity(self, identity: WindowsIdentity, message: bytes) -> str:
        """Подписывает доказательство владения ключом."""


class CertificateStore(Protocol):
    """Перечисляет публичные сертификаты и доверенные корни."""

    def records(self, store_name: str) -> Generator[bytes, None, None]:
        """Читает сертификаты в DER."""

    def trusted_roots(self) -> list[tuple[bytes, str, bool | set[str]]]:
        """Возвращает сертификаты, кодировки и назначение доверенных корней."""


class SigningKey(Protocol):
    """Ограничивает доступ к ключу подписью и чтением открытого сертификата."""

    def get_certificate_pem(self) -> str:
        """Возвращает сертификат ключа."""

    def sign_digest(self, canonical_bytes: bytes, scheme: str = "PSS") -> str:
        """Подписывает канонические байты внутри системного провайдера."""


def is_windows() -> bool:
    """Определяет доступность адаптеров Windows."""
    return sys.platform == "win32"


def capabilities() -> dict[str, str | bool]:
    """Проверяет наличие провайдера без создания ключей, регистрации или сетевого доступа."""
    if is_windows():
        from .windows.tpm import HardwareSigningBridge

        reason = "" if HardwareSigningBridge.is_tpm_available() else "Недоступен провайдер TPM 2.0 (CNG)."
    elif sys.platform == "darwin":
        from .macos.security import unavailable_reason

        reason = unavailable_reason()
    elif sys.platform == "linux":
        from .linux.security import unavailable_reason

        reason = unavailable_reason()
    else:
        reason = "На этой платформе нет провайдера аппаратной подписи и mTLS."
    return {"platform": sys.platform, "supported": not reason, "reason": reason}


def require_windows() -> None:
    """Останавливает аппаратную операцию до доступа к профилю на неподдерживаемой ОС."""
    if not is_windows():
        raise EnrollmentError(str(capabilities()["reason"]))


def profile() -> Profile:
    """Выбирает путь и блокировку регистрации."""
    require_windows()
    from .windows import profile

    return profile


def keys() -> KeyStore:
    """Выбирает средства создания и привязки ключа."""
    require_windows()
    from .windows import keys

    return keys


def certificate_store() -> CertificateStore:
    """Выбирает источник сертификатов и доверенных корней."""
    require_windows()
    from .windows import certificate_store

    return certificate_store


def registered_key(identity: WindowsIdentity) -> SigningKey:
    """Выбирает ключ, привязанный к сертификату текущей операции."""
    require_windows()
    from .windows.signing_key_resolver import WindowsStoreSigningBridge

    return WindowsStoreSigningBridge(identity)


def hardware_key(
    key_name: str,
    require_biometrics: bool,
    cert_path: str | None,
    cert_pem: str | None,
    ca_cert_path: str | None,
    certificate_resolver: Callable[[Any], str] | None = None,
) -> SigningKey:
    """Открывает именованный ключ только после проверки аппаратного провайдера."""
    info = capabilities()
    if not info["supported"]:
        raise EnrollmentError(str(info["reason"]))
    from .windows.tpm import HardwareSigningBridge

    return HardwareSigningBridge(
        key_name,
        require_biometrics,
        cert_path,
        cert_pem,
        ca_cert_path,
        certificate_resolver=certificate_resolver,
    )


def send(
    request: PreparedRequest,
    identity: WindowsIdentity,
    timeout: float | tuple[float | None, float | None] | None,
) -> Response:
    """Выполняет mTLS с ключом зарегистрированного удостоверения."""
    if not is_windows():
        raise SSLError(str(capabilities()["reason"]))
    from .windows import schannel

    return schannel.send(request, identity, timeout)
