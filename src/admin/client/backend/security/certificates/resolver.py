"""Ищет файлы сертификатов и ключей."""

import os
import sys


def find_certificate_file(
    custom_path: str | None = None,
    env_var: str = "ADMIN_CLIENT_CERT_PATH",
    default_filenames: tuple = ("admin_client.crt",),
) -> str | None:
    """
    Ищет файл сертификата по переданному пути, переменным окружения и стандартным путям системы.
    """
    if custom_path and os.path.exists(custom_path):
        return custom_path

    env_val = os.getenv(env_var)
    if env_val and os.path.exists(env_val):
        return env_val

    candidates = []
    for fname in default_filenames:
        candidates.extend(
            [
                f"./certs/{fname}",
                f"/certs/{fname}",
                f"certs/{fname}",
            ]
        )
        if sys.platform == "win32":
            appdata = os.getenv("APPDATA")
            if appdata:
                candidates.append(os.path.join(appdata, "FinancialAgent", "certs", fname))
            localappdata = os.getenv("LOCALAPPDATA")
            if localappdata:
                candidates.append(os.path.join(localappdata, "FinancialAgent", "certs", fname))
        else:
            candidates.append(os.path.expanduser(f"~/.financial_agent/certs/{fname}"))

    for c in candidates:
        if c and os.path.exists(c):
            return c
    return None
