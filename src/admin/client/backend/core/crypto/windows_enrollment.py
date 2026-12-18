"""Регистрирует удостоверение рабочего места в хранилище Windows."""

import base64
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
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
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID

_ROOT_NAME = "Financial AI Agent Root Authority"
_RENEWAL_CA_NAME = "Financial AI Agent Admin Device Renewal Authority"
_WORKSTATION_NAME = "superadmin-workstation"
_WORKSTATION_ROLE = "admin_operator"
_WORKSTATION_SUBJECT = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Financial AI Agent Platform"),
    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, _WORKSTATION_ROLE),
    x509.NameAttribute(NameOID.COMMON_NAME, _WORKSTATION_NAME),
])
_MAX_PEM_BYTES = 32 * 1024
_RENEWAL_WINDOW = timedelta(days=15)
_RENEWAL_PROOF_PREFIX = b"FIAA-ADMIN-DEVICE-RENEWAL-V1\n"
_RENEWAL_LEAF_EXTENSIONS = frozenset({
    ExtensionOID.BASIC_CONSTRAINTS,
    ExtensionOID.KEY_USAGE,
    ExtensionOID.EXTENDED_KEY_USAGE,
    ExtensionOID.SUBJECT_KEY_IDENTIFIER,
    ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
})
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
        state.get(key) is not None and not isinstance(state[key], dict) for key in ("active", "pending", "renewal")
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


def _find_trusted_root(
    certificate: x509.Certificate | None = None, *, fingerprint: str | None = None,
) -> x509.Certificate:
    """Находит корень проекта Windows по подписи первичного сертификата или закреплённому SHA-256."""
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
            if root.subject != root.issuer:
                continue
            if fingerprint is not None and root.fingerprint(hashes.SHA256()).hex() != fingerprint:
                continue
            names = root.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if len(names) != 1 or names[0].value != _ROOT_NAME:
                continue
            if not root.not_valid_before_utc <= now < root.not_valid_after_utc:
                continue
            if not root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                continue
            root.verify_directly_issued_by(root)
            if certificate is not None:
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
        try:
            identity = _active_identity(state)
        except EnrollmentError:
            identity = None
        pending = state.get("pending")
        result: dict[str, object] = {"supported": True, "active": identity is not None, "pending": pending}
        if identity is not None:
            renewal_due = datetime.fromisoformat(identity.expires_at) - datetime.now(UTC) <= _RENEWAL_WINDOW
            result.update(thumbprint=identity.thumbprint, expires_at=identity.expires_at, renewal_due=renewal_due)
        return result


def _create_request() -> dict[str, str]:
    """Создаёт отдельный ключ Windows и возвращает только публичные данные CSR."""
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
    return {
        "request_id": uuid4().hex,
        "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        "csr_sha256": sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest(),
    }


def prepare_request(*, replace_pending: bool = False) -> dict[str, str]:
    """Создаёт неэкспортируемый ключ Windows и возвращает открытый запрос и его SHA-256."""
    with _mutation_lock():
        state = _read_state()
        if (pending := state.get("pending")) and not replace_pending:
            return pending
        pending = _create_request()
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
        return _active_identity(_read_state())


def _active_identity(state: dict[str, Any]) -> WindowsIdentity | None:
    """Проверяет удостоверение и отдельно восстанавливает корень для TLS сервера."""
    active = state.get("active")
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

    if "renewal_issuer_pem" in active:
        issuer_pin = active.get("renewal_issuer_sha256")
        server_pin = active.get("server_ca_sha256")
        if not isinstance(server_pin, str) or re.fullmatch(r"[0-9a-f]{64}", server_pin) is None:
            raise EnrollmentError("Отсутствует закреплённый отпечаток корня TLS сервера.")
        if not isinstance(issuer_pin, str) or re.fullmatch(r"[0-9a-f]{64}", issuer_pin) is None:
            raise EnrollmentError("Отсутствует закреплённый отпечаток центра продления.")
        issuer = _validate_renewal_issuer(active["renewal_issuer_pem"], issuer_pin)
        _verify_renewed_certificate(certificate, issuer)
        root = _find_trusted_root(fingerprint=server_pin)
    else:
        root = _find_trusted_root(certificate)
    return WindowsIdentity(
        thumbprint=thumbprint,
        certificate_pem=active["certificate_pem"],
        ca_pem=root.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        expires_at=certificate.not_valid_after_utc.isoformat(),
    )


def _validate_renewal_issuer(pem: str, fingerprint: str | None) -> x509.Certificate:
    """Проверяет полномочия отдельного CA продления, полученного через подтверждённый TLS."""
    try:
        if not isinstance(pem, str) or len(pem) > _MAX_PEM_BYTES:
            raise ValueError("invalid CA response")
        issuer, = x509.load_pem_x509_certificates(pem.encode("ascii"))
        expected_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, _RENEWAL_CA_NAME)])
        now = datetime.now(UTC)
        constraints = issuer.extensions.get_extension_for_class(x509.BasicConstraints)
        usage = issuer.extensions.get_extension_for_class(x509.KeyUsage)
        eku = issuer.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        key = issuer.public_key()
        if (
            issuer.subject != expected_name or issuer.issuer != expected_name
            or not issuer.not_valid_before_utc <= now < issuer.not_valid_after_utc
            or constraints.value != x509.BasicConstraints(ca=True, path_length=0) or not constraints.critical
            or not usage.critical
            or usage.value != x509.KeyUsage(False, False, False, False, False, True, True, False, False)
            or not eku.critical or list(eku.value) != [ExtendedKeyUsageOID.CLIENT_AUTH]
            or not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072 or key.public_numbers().e != 65537
            or (fingerprint is not None and issuer.fingerprint(hashes.SHA256()).hex() != fingerprint)
        ):
            raise ValueError("invalid CA profile")
        issuer.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound) as exc:
        raise EnrollmentError("Сервер вернул недоверенный центр продления сертификата.") from exc
    return issuer


def _verify_renewed_certificate(certificate: x509.Certificate, issuer: x509.Certificate) -> None:
    """Проверяет профиль, сроки и подпись сертификата из отдельного центра продления."""
    try:
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage)
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
        eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        key = certificate.public_key()
        now = datetime.now(UTC)
        if (
            certificate.subject != _WORKSTATION_SUBJECT or constraints.value.ca or not constraints.critical
            or not usage.critical
            or usage.value != x509.KeyUsage(True, False, False, False, False, False, False, False, False)
            or list(eku) != [ExtendedKeyUsageOID.CLIENT_AUTH]
            or not isinstance(key, rsa.RSAPublicKey) or not 2048 <= key.key_size <= 4096
            or key.public_numbers().e != 65537 or certificate.serial_number.bit_length() != 159
            or {ext.oid for ext in certificate.extensions} != _RENEWAL_LEAF_EXTENSIONS
            or not issuer.not_valid_before_utc <= certificate.not_valid_before_utc <= now
            or not now < certificate.not_valid_after_utc <= issuer.not_valid_after_utc
            or certificate.not_valid_after_utc - certificate.not_valid_before_utc > timedelta(days=90, minutes=5)
        ):
            raise ValueError("invalid renewed certificate profile")
        certificate.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound) as exc:
        raise EnrollmentError("Сертификат продления не соответствует доверенному профилю администратора.") from exc


def _link_renewed_certificate(certificate: x509.Certificate, thumbprint: str) -> None:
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


def renew_windows_identity(
    issue: Callable[[WindowsIdentity, str, str], tuple[str, str]],
) -> dict[str, str]:
    """Продлевает действующее удостоверение через закреплённый TLS-канал и сохраняет CSR для повторов."""
    if sys.platform != "win32":
        return {"status": "not_due"}
    with _mutation_lock():
        state = _read_state()
        identity = _active_identity(state)
        if identity is None or datetime.fromisoformat(identity.expires_at) - datetime.now(UTC) > _RENEWAL_WINDOW:
            return {"status": "not_due"}
        previous = x509.load_pem_x509_certificate(identity.certificate_pem.encode("ascii"))
        previous_pin = previous.fingerprint(hashes.SHA256()).hex()
        pending = state.get("renewal")
        if not pending or pending.get("previous_sha256") != previous_pin:
            _store_key_operation(identity.thumbprint)
            pending = {**_create_request(), "previous_sha256": previous_pin}
            _write_state({**state, "renewal": pending})
        issuer_pin = state["active"].get("renewal_issuer_sha256")

    csr_pem = pending.get("csr_pem")
    if not isinstance(csr_pem, str):
        raise EnrollmentError("Сохранённый запрос продления недействителен.")
    csr = _load_csr(csr_pem)
    csr_pin = sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest()
    if csr_pin != pending.get("csr_sha256") or csr.public_key() == previous.public_key():
        raise EnrollmentError("Сохранённый запрос продления недействителен.")
    message = _RENEWAL_PROOF_PREFIX + f"{previous_pin}\n{csr_pin}".encode("ascii")
    certificate_pem, issuer_pem = issue(identity, csr_pem, sign_with_windows_identity(identity, message))
    issuer = _validate_renewal_issuer(issuer_pem, issuer_pin)
    certificate = _validate_response(certificate_pem, csr)
    _verify_renewed_certificate(certificate, issuer)
    if certificate.not_valid_after_utc <= previous.not_valid_after_utc:
        raise EnrollmentError("Сервер вернул сертификат без продления срока действия.")
    return _activate_renewed_certificate(identity, pending, certificate, issuer)


def _activate_renewed_certificate(
    identity: WindowsIdentity, pending: dict[str, str], certificate: x509.Certificate, issuer: x509.Certificate,
) -> dict[str, str]:
    """Активирует продление после сохранения того же CSR, сохраняя прежний сертификат при сбое."""
    thumbprint = certificate.fingerprint(hashes.SHA1()).hex().upper()
    expiry = certificate.not_valid_after_utc.isoformat()
    result = {"status": "renewed", "thumbprint": thumbprint, "expires_at": expiry}
    with _mutation_lock():
        state = _read_state()
        active = state.get("active") or {}
        if active.get("thumbprint") == thumbprint:
            return result
        if active.get("thumbprint") != identity.thumbprint or state.get("renewal") != pending:
            raise EnrollmentError("Локальная регистрация изменилась во время продления.")
        root = x509.load_pem_x509_certificate(identity.ca_pem.encode("ascii"))
        server_ca_sha256 = root.fingerprint(hashes.SHA256()).hex()
        _find_trusted_root(fingerprint=server_ca_sha256)
        _link_renewed_certificate(certificate, thumbprint)
        state["active"] = {
            "thumbprint": thumbprint,
            "expires_at": expiry,
            "certificate_pem": certificate.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            "server_ca_sha256": server_ca_sha256,
            "renewal_issuer_pem": issuer.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            "renewal_issuer_sha256": issuer.fingerprint(hashes.SHA256()).hex(),
        }
        del state["renewal"]
        _write_state(state)
    return result
