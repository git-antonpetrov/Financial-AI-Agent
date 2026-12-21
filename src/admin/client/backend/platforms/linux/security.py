"""Диагностирует ограничения доступа к TPM на Linux."""

import os
from pathlib import Path


def unavailable_reason() -> str:
    """Отличает отсутствие TPM и прав от отсутствия интеграции системного TLS."""
    nodes = [path for path in (Path("/dev/tpmrm0"), Path("/dev/tpm0")) if path.is_char_device()]
    if not nodes:
        return "Устройство TPM 2.0 недоступно."
    if not any(os.access(path, os.R_OK | os.W_OK) for path in nodes):
        return "Процесс не имеет доступа к устройству TPM 2.0."
    return "Подключение ключа TPM 2.0 к системному TLS и подпись RSA-PSS не подтверждены."
