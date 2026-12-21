"""Вызывает системные инструменты и обращается к ключам Windows."""

import base64
import os
import re
import subprocess
import sys
from pathlib import Path

from .state import EnrollmentError, WindowsIdentity

_PRIVATE_KEY_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$store = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
$store.Open('ReadOnly,OpenExistingOnly')
try {
    $found = $store.Certificates.Find('FindByThumbprint', $thumbprint, $false)
    if ($found.Count -ne 1 -or -not $found[0].HasPrivateKey) { throw 'Credential is missing' }
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($found[0])
    try {
        if ($rsa -isnot [System.Security.Cryptography.RSACng] -or $rsa.Key.ExportPolicy -ne 0) {
            throw 'Credential key does not match the required export policy'
        }
        if ($sign) {
            $bytes = [Convert]::FromBase64String([Console]::In.ReadToEnd())
            $signature = $rsa.SignData($bytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                [System.Security.Cryptography.RSASignaturePadding]::Pss)
            [Console]::Out.Write([Convert]::ToBase64String($signature))
        }
    }
    finally { if ($null -ne $rsa) { $rsa.Dispose() } }
}
finally { $store.Dispose() }
"""


def windows_system_binary(filename: str) -> Path:
    """Находит штатную утилиту Windows по абсолютному пути."""
    system_root = os.environ.get("SystemRoot")
    if sys.platform != "win32" or not system_root:
        raise EnrollmentError("Системная криптография Windows недоступна.")
    executable = Path(system_root) / "System32" / filename
    if not executable.is_file():
        raise EnrollmentError("Требуемая системная утилита Windows недоступна.")
    return executable


def _run_windows_tool(
    executable: str,
    args: list[str],
    error_message: str,
    *,
    stdin: bytes = b"",
) -> bytes:
    """Запускает утилиту без диалога и без публикации её вывода об ошибках."""
    try:
        result = subprocess.run(
            [str(windows_system_binary(executable)), *args],
            input=stdin,
            capture_output=True,
            check=True,
            timeout=45,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise EnrollmentError(error_message) from exc
    return result.stdout


def _store_key_operation(thumbprint: str, message: bytes | None = None) -> bytes:
    """Проверяет закрытый ключ выбранного сертификата или подписывает данные."""
    if re.fullmatch(r"[0-9A-F]{40}", thumbprint) is None:
        raise EnrollmentError("Некорректный отпечаток клиентского сертификата.")
    sign_flag = "$true" if message is not None else "$false"
    script = f"$thumbprint = '{thumbprint}'; $sign = {sign_flag}\n{_PRIVATE_KEY_SCRIPT}"
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    return _run_windows_tool(
        r"WindowsPowerShell\v1.0\powershell.exe",
        ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        "Не удалось использовать неэкспортируемый ключ сертификата Windows.",
        stdin=base64.b64encode(message) if message is not None else b"",
    )


def sign_with_windows_identity(identity: WindowsIdentity, message: bytes) -> str:
    """Возвращает подпись RSA-PSS выбранным ключом Windows в Base64."""
    signature = _store_key_operation(identity.thumbprint, message).strip()
    try:
        if not base64.b64decode(signature, validate=True):
            raise ValueError("empty signature")
    except ValueError as exc:
        raise EnrollmentError("Windows вернула некорректную подпись.") from exc
    return signature.decode("ascii")
