"""Вызывает системные инструменты и обращается к ключам Windows."""

import base64
import os
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ...security.credentials import EnrollmentError, WindowsIdentity
from .tpm import HardwareSigningBridge, rsa_bits

_PRIVATE_KEY_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$store = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
$store.Open('ReadOnly,OpenExistingOnly')
try {
    $found = $store.Certificates.Find('FindByThumbprint', $thumbprint, $false)
    if ($found.Count -ne 1 -or -not $found[0].HasPrivateKey) { throw 'Credential is missing' }
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($found[0])
    try {
        if ($rsa -is [System.Security.Cryptography.RSACng] -and
            $rsa.Key.Provider.Provider -eq 'Microsoft Software Key Storage Provider') {
            exit 42
        }
        if ($rsa -isnot [System.Security.Cryptography.RSACng] -or $rsa.Key.ExportPolicy -ne 0 -or
            $rsa.Key.Provider.Provider -ne 'Microsoft Platform Crypto Provider') {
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
    if not HardwareSigningBridge.is_tpm_available():
        raise EnrollmentError("Недоступен провайдер TPM 2.0 (CNG).")
    if re.fullmatch(r"[0-9A-F]{40}", thumbprint) is None:
        raise EnrollmentError("Некорректный отпечаток клиентского сертификата.")
    sign_flag = "$true" if message is not None else "$false"
    script = f"$thumbprint = '{thumbprint}'; $sign = {sign_flag}\n{_PRIVATE_KEY_SCRIPT}"
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    try:
        return _run_windows_tool(
            r"WindowsPowerShell\v1.0\powershell.exe",
            ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            "Не удалось использовать неэкспортируемый ключ TPM сертификата Windows.",
            stdin=base64.b64encode(message) if message is not None else b"",
        )
    except EnrollmentError as exc:
        failure = exc.__cause__
        if isinstance(failure, subprocess.CalledProcessError) and failure.returncode == 42:
            raise EnrollmentError("windows_software_key") from exc
        raise


def sign_with_windows_identity(identity: WindowsIdentity, message: bytes) -> str:
    """Возвращает подпись RSA-PSS выбранным ключом Windows в Base64."""
    signature = _store_key_operation(identity.thumbprint, message).strip()
    try:
        if not base64.b64decode(signature, validate=True):
            raise ValueError("empty signature")
    except ValueError as exc:
        raise EnrollmentError("Windows вернула некорректную подпись.") from exc
    return signature.decode("ascii")


def create_request(subject: str) -> str:
    """Создаёт неэкспортируемый ключ TPM и возвращает публичный запрос."""
    bits = rsa_bits()
    policy = f"""[Version]
Signature="$Windows NT$"

[NewRequest]
Subject = "CN={subject}"
RequestType = PKCS10
ProviderName = "Microsoft Platform Crypto Provider"
KeyAlgorithm = RSA
KeyLength = {bits}
HashAlgorithm = SHA256
KeyUsage = 0x80
MachineKeySet = FALSE
Exportable = FALSE
"""
    with TemporaryDirectory() as temp:
        config, request = Path(temp) / "workstation.inf", Path(temp) / "workstation.req"
        try:
            config.write_text(policy, encoding="ascii")
            _run_windows_tool(
                "certreq.exe",
                ["-q", "-new", "-user", str(config), str(request)],
                f"Windows не смогла создать запрос на клиентский сертификат с ключом TPM RSA-{bits}.",
            )
            return request.read_text(encoding="utf-8-sig")
        except OSError as exc:
            raise EnrollmentError("Не удалось подготовить запрос на клиентский сертификат.") from exc


def install_certificate(certificate: x509.Certificate, thumbprint: str) -> None:
    """Связывает сертификат с ключом ранее созданного запроса."""
    try:
        _store_key_operation(thumbprint)
    except EnrollmentError:
        try:
            with TemporaryDirectory() as temp:
                response = Path(temp) / "workstation.cer"
                response.write_bytes(certificate.public_bytes(serialization.Encoding.DER))
                _run_windows_tool(
                    "certreq.exe",
                    ["-q", "-accept", "-user", str(response)],
                    "Windows не смогла связать сертификат с ранее созданным ключом.",
                )
        except OSError as exc:
            raise EnrollmentError("Не удалось подготовить сертификат для установки.") from exc
        _store_key_operation(thumbprint)


def link_renewed_certificate(certificate: x509.Certificate, thumbprint: str) -> None:
    """Связывает проверенный открытый сертификат с существующим неэкспортируемым ключом CNG."""
    try:
        _store_key_operation(thumbprint)
        return
    except EnrollmentError:
        pass
    message = "Windows не смогла связать продлённый сертификат с новым ключом."
    try:
        with TemporaryDirectory() as temp:
            path = Path(temp) / "workstation.cer"
            path.write_bytes(certificate.public_bytes(serialization.Encoding.DER))
            _run_windows_tool("certutil.exe", ["-user", "-f", "-addstore", "My", str(path)], message)
            _run_windows_tool("certutil.exe", ["-user", "-repairstore", "My", thumbprint], message)
    except OSError as exc:
        raise EnrollmentError(message) from exc
    _store_key_operation(thumbprint)


def check_key(thumbprint: str) -> None:
    """Проверяет аппаратный провайдер и запрет экспорта."""
    _store_key_operation(thumbprint)
