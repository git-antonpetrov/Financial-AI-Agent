"""Разрешает и проверяет парольную фразу для шифрования приватного ключа Root CA."""

import os

try:
    from src.common.security.production_secrets import (
        is_known_placeholder_secret,
        strict_security_enabled,
    )
except ImportError:
    from common.security.production_secrets import (
        is_known_placeholder_secret,
        strict_security_enabled,
    )


def resolve_root_ca_passphrase(env_var_name: str = "ROOT_CA_PASSPHRASE") -> str:
    """Возвращает и валидирует парольную фразу для шифрования приватного ключа Root CA.

    Аргументы:
        env_var_name: Имя переменной окружения с парольной фразой.

    Возвращает:
        Проверенная парольная фраза без крайних пробелов.

    Вызывает:
        RuntimeError: Переменная не задана или содержит известный плейсхолдер
            при включённом STRICT_SECURITY.
        ValueError: Длина парольной фразы меньше 16 символов.
    """
    passphrase = os.getenv(env_var_name, "").strip()

    if not passphrase:
        raise RuntimeError(
            f"Критическая ошибка безопасности: переменная окружения {env_var_name} не задана. "
            f"Запуск Root CA без парольной фразы категорически запрещен."
        )

    if len(passphrase) < 16:
        raise ValueError(
            f"Парольная фраза {env_var_name} слишком короткая ({len(passphrase)} символов). "
            f"Минимальная допустимая длина для Root CA — 16 символов (рекомендуется 32+)."
        )

    if strict_security_enabled() and is_known_placeholder_secret(env_var_name, passphrase):
        raise RuntimeError(
            f"STRICT_SECURITY: обнаружена шаблонная парольная фраза в {env_var_name}."
        )

    return passphrase
