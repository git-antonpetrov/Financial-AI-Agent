"""Регистрирует удостоверение рабочего места в хранилище Windows."""

import base64
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
from typing import Any
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_ROOT_NAME = "Financial AI Agent Root Authority"
_WORKSTATION_NAME = "superadmin-workstation"
_WORKSTATION_ROLE = "admin_operator"
_MAX_PEM_BYTES = 32 * 1024
_LOCK = threading.RLock()
_CSR_POLICY = f"""[Version]
Signature="$Windows NT$"

[NewRequest]
Subject = "CN={_WORKSTATION_NAME}"
RequestType = PKCS10
ProviderName = "Microsoft Software Key Storage Provider"
KeyAlgorithm = RSA
KeyLength = 3072
HashAlgorithm = SHA256
KeyUsage = 0x80
MachineKeySet = FALSE
Exportable = FALSE
"""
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


class EnrollmentError(RuntimeError):
    """Сообщает безопасную для интерфейса ошибку регистрации."""


@dataclass(frozen=True, slots=True)
class WindowsIdentity:
    """Хранит отпечаток удостоверения, его открытый сертификат и доверенный корень."""

    thumbprint: str
    certificate_pem: str
    ca_pem: str
    expires_at: str


def _state_path() -> Path:
    """Возвращает путь состояния регистрации в локальном профиле Windows."""
    profile = os.environ.get("LOCALAPPDATA")
    if sys.platform != "win32" or not profile:
        raise EnrollmentError("Регистрация сертификата доступна только в профиле Windows.")
    return Path(profile) / "FinancialAgent" / "enrollment" / "state.json"


def _read_state() -> dict[str, Any]:
    """Возвращает состояние или останавливает работу при повреждении файла."""
    path = _state_path()
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise EnrollmentError("Не удалось прочитать локальное состояние регистрации.") from exc
    if not isinstance(state, dict) or any(
        state.get(key) is not None and not isinstance(state[key], dict) for key in ("active", "pending")
    ):
        raise EnrollmentError("Некорректное локальное состояние регистрации.")
    return state


def _write_state(state: dict[str, Any]) -> None:
    """Атомарно сохраняет состояние без закрытого ключа."""
    path = _state_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=path.parent) as temp:
            replacement = Path(temp) / "state.json"
            replacement.write_text(json.dumps(state), encoding="utf-8")
            replacement.replace(path)
    except OSError as exc:
        raise EnrollmentError("Не удалось сохранить регистрацию устройства.") from exc


@contextmanager
def _mutation_lock() -> Iterator[None]:
    """Удерживает блокировку записи до возврата из Windows и сохранения состояния."""
    path = _state_path()
    if sys.platform != "win32":
        raise EnrollmentError("Регистрация сертификата доступна только в профиле Windows.")
    import msvcrt

    with _LOCK:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with (path.parent / "state.lock").open("a+b") as lock:
                lock.seek(0)
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                except OSError as exc:
                    raise EnrollmentError("Другая копия приложения выполняет регистрацию устройства.") from exc
                try:
                    yield
                finally:
                    lock.seek(0)
                    msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError as exc:
            raise EnrollmentError("Не удалось открыть локальное состояние для регистрации.") from exc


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
    executable: str, args: list[str], error_message: str, *, stdin: bytes = b"",
) -> bytes:
    """Запускает утилиту без диалога и без публикации её вывода об ошибках."""
    try:
        result = subprocess.run(
            [str(windows_system_binary(executable)), *args],
            input=stdin, capture_output=True, check=True, timeout=45,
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


def _load_csr(pem: str) -> x509.CertificateSigningRequest:
    """Проверяет формат, размер и подпись локально созданного запроса."""
    if len(pem) > _MAX_PEM_BYTES:
        raise EnrollmentError("Запрос сертификата превышает допустимый размер.")
    try:
        csr = x509.load_pem_x509_csr(pem.encode("ascii"))
        if csr.is_signature_valid:
            return csr
    except (ValueError, UnsupportedAlgorithm):
        pass
    raise EnrollmentError("Запрос сертификата Windows не прошёл проверку подписи.")


def _find_trusted_root(certificate: x509.Certificate) -> x509.Certificate:
    """Находит подписавший сертификат корень проекта в доверенных центрах Windows."""
    now = datetime.now(UTC)
    try:
        roots = ssl.enum_certificates("ROOT")
    except OSError as exc:
        raise EnrollmentError("Не удалось открыть доверенные корневые центры Windows.") from exc
    for encoded, encoding, trust in roots:
        if encoding != "x509_asn" or (
            trust is not True and ExtendedKeyUsageOID.SERVER_AUTH.dotted_string not in trust
        ):
            continue
        try:
            root = x509.load_der_x509_certificate(encoded)
            if root.subject != certificate.issuer or root.subject != root.issuer:
                continue
            names = root.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if len(names) != 1 or names[0].value != _ROOT_NAME:
                continue
            if not root.not_valid_before_utc <= now < root.not_valid_after_utc:
                continue
            if not root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                continue
            root.verify_directly_issued_by(root)
            certificate.verify_directly_issued_by(root)
            return root
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound):
            continue
    raise EnrollmentError("Цепочка сертификата не соответствует доверенному центру Financial AI Agent в Windows.")


def _validate_response(pem: str, csr: x509.CertificateSigningRequest) -> x509.Certificate:
    """Проверяет срок, профиль и соответствие сертификата ключу утверждённого запроса."""
    if len(pem) > _MAX_PEM_BYTES:
        raise EnrollmentError("Сертификат превышает допустимый размер.")
    try:
        certificates = x509.load_pem_x509_certificates(pem.encode("ascii"))
        certificate, = certificates
        now = datetime.now(UTC)
        if (
            certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            != [x509.NameAttribute(NameOID.COMMON_NAME, _WORKSTATION_NAME)]
            or certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
            != [x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, _WORKSTATION_ROLE)]
            or not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc
            or certificate.public_key() != csr.public_key()
            or certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or list(certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
            != [ExtendedKeyUsageOID.CLIENT_AUTH]
        ):
            raise ValueError("wrong workstation profile")
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        if not usage.digital_signature or usage.key_cert_sign or usage.crl_sign:
            raise ValueError("wrong workstation key usage")
    except (ValueError, TypeError, UnsupportedAlgorithm, x509.ExtensionNotFound) as exc:
        raise EnrollmentError("Сертификат не соответствует текущему запросу или профилю администратора.") from exc
    return certificate


def get_enrollment_status() -> dict[str, object]:
    """Возвращает состояние Windows и открытый запрос для продолжения регистрации."""
    if sys.platform != "win32":
        return {"supported": False, "active": False, "pending": None}
    with _LOCK:
        state = _read_state()
        active = state.get("active")
        pending = state.get("pending")
        result: dict[str, object] = {"supported": True, "active": bool(active), "pending": pending}
        if active:
            result.update(thumbprint=active.get("thumbprint"), expires_at=active.get("expires_at"))
        return result


def prepare_request(*, replace_pending: bool = False) -> dict[str, str]:
    """Создаёт неэкспортируемый ключ Windows и возвращает открытый запрос и его SHA-256."""
    with _mutation_lock():
        state = _read_state()
        if (pending := state.get("pending")) and not replace_pending:
            return pending
        with TemporaryDirectory() as temp:
            config, request = Path(temp) / "workstation.inf", Path(temp) / "workstation.req"
            try:
                config.write_text(_CSR_POLICY, encoding="ascii")
                _run_windows_tool(
                    "certreq.exe", ["-q", "-new", "-user", str(config), str(request)],
                    "Windows не смогла создать запрос на клиентский сертификат.",
                )
                csr = _load_csr(request.read_text(encoding="utf-8-sig"))
            except OSError as exc:
                raise EnrollmentError("Не удалось подготовить запрос на клиентский сертификат.") from exc
        pending = {
            "request_id": uuid4().hex,
            "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            "csr_sha256": sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest(),
        }
        _write_state({**state, "pending": pending})
        return pending


def install_response(request_id: str, certificate_pem: str) -> dict[str, str]:
    """Устанавливает выданный сертификат и атомарно переключает активное удостоверение."""
    with _mutation_lock():
        state = _read_state()
        pending = state.get("pending")
        if not pending or pending.get("request_id") != request_id:
            raise EnrollmentError("Ответ не относится к открытому запросу регистрации.")
        certificate = _validate_response(certificate_pem, _load_csr(pending["csr_pem"]))
        _find_trusted_root(certificate)
        thumbprint = certificate.fingerprint(hashes.SHA1()).hex().upper()
        pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
        try:
            _store_key_operation(thumbprint)
        except EnrollmentError:
            try:
                with TemporaryDirectory() as temp:
                    response = Path(temp) / "workstation.cer"
                    response.write_bytes(certificate.public_bytes(serialization.Encoding.DER))
                    _run_windows_tool(
                        "certreq.exe", ["-q", "-accept", "-user", str(response)],
                        "Windows не смогла связать сертификат с ранее созданным ключом.",
                    )
            except OSError as exc:
                raise EnrollmentError("Не удалось подготовить сертификат для установки.") from exc
            _store_key_operation(thumbprint)
        active = {
            "thumbprint": thumbprint,
            "expires_at": certificate.not_valid_after_utc.isoformat(),
            "certificate_pem": pem,
        }
        _write_state({"active": active})
        return {"thumbprint": thumbprint, "expires_at": active["expires_at"]}


def get_active_windows_identity() -> WindowsIdentity | None:
    """Получает активный сертификат с корнем проекта либо сохраняет прежний режим PEM."""
    if sys.platform != "win32":
        return None
    with _LOCK:
        active = _read_state().get("active")
        if not active:
            return None
        try:
            certificate = x509.load_pem_x509_certificate(active["certificate_pem"].encode("ascii"))
            now = datetime.now(UTC)
            thumbprint = certificate.fingerprint(hashes.SHA1()).hex().upper()
            if thumbprint != active["thumbprint"] or not certificate.not_valid_before_utc <= now < (
                certificate.not_valid_after_utc
            ):
                raise ValueError("invalid local identity")
        except (KeyError, AttributeError, TypeError, ValueError) as exc:
            raise EnrollmentError("Активный сертификат Windows недействителен. Обнови регистрацию.") from exc
        root = _find_trusted_root(certificate)
        return WindowsIdentity(
            thumbprint=thumbprint,
            certificate_pem=active["certificate_pem"],
            ca_pem=root.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            expires_at=certificate.not_valid_after_utc.isoformat(),
        )
