"""Диагностирует ограничения профиля ключей macOS."""

from pathlib import Path


def unavailable_reason() -> str:
    """Наличие Keychain не подтверждает аппаратные RSA-PSS и mTLS."""
    if not Path("/System/Library/Frameworks/Security.framework").is_dir():
        return "Недоступен Keychain (Security.framework)."
    return "Для Secure Enclave не подтверждены аппаратный RSA-PSS и клиентский TLS с ключом Keychain."
