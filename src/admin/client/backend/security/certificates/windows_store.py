"""Получает сертификаты из Windows."""

import ctypes
import datetime
import os
import sys
import tempfile
from collections.abc import Generator
from contextlib import closing
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID


def public_key_der(key: Any) -> bytes:
    """Приводит открытый ключ, PEM или DER к формату SubjectPublicKeyInfo."""
    if isinstance(key, str):
        key = key.encode("utf-8")
    if isinstance(key, bytes):
        if b"-----BEGIN" not in key:
            return key
        key = serialization.load_pem_public_key(key)
    if not hasattr(key, "public_bytes"):
        raise TypeError("Неизвестный формат открытого ключа.")
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _crypto_api() -> Any:
    """Настраивает сигнатуры системных функций с учётом размера указателей."""
    from ctypes import wintypes

    crypt32 = ctypes.windll.crypt32
    crypt32.CertOpenStore.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.LPCWSTR,
    ]
    crypt32.CertOpenStore.restype = ctypes.c_void_p

    crypt32.CertEnumCertificatesInStore.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    crypt32.CertEnumCertificatesInStore.restype = ctypes.c_void_p

    crypt32.CertCloseStore.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    crypt32.CertCloseStore.restype = wintypes.BOOL

    crypt32.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
    crypt32.CertFreeCertificateContext.restype = wintypes.BOOL

    return crypt32


class _CertificateContext(ctypes.Structure):
    """Описывает системный буфер DER в структуре CERT_CONTEXT."""

    _fields_ = [
        ("dwCertEncodingType", ctypes.c_uint32),
        ("pbCertEncoded", ctypes.c_void_p),
        ("cbCertEncoded", ctypes.c_uint32),
        ("pCertInfo", ctypes.c_void_p),
        ("hCertStore", ctypes.c_void_p),
    ]


def _store_records(store_name: str) -> Generator[bytes, None, None]:
    """Читает хранилища пользователя и компьютера, закрывая дескрипторы при первом совпадении."""
    api = _crypto_api()
    provider_system_w = 10
    readonly = 0x00008000
    current_user, local_machine = 0x00010000, 0x00020000
    for location in (current_user, local_machine):
        store = api.CertOpenStore(provider_system_w, 0, None, location | readonly, store_name)
        if not store:
            continue
        pointer = None
        try:
            while True:
                # Системная функция освобождает предыдущий контекст при переходе к следующему.
                pointer = api.CertEnumCertificatesInStore(store, pointer)
                if not pointer:
                    break
                context = _CertificateContext.from_address(pointer)
                yield ctypes.string_at(context.pbCertEncoded, context.cbCertEncoded)
        finally:
            if pointer:
                api.CertFreeCertificateContext(pointer)
            api.CertCloseStore(store, 0)


def _matches_name(name: x509.Name, expected: str | None) -> bool:
    """Проверяет совпадение с одним из общих имён сертификата."""
    return expected is None or any(
        expected.lower() in str(item.value).lower() for item in name.get_attributes_for_oid(NameOID.COMMON_NAME)
    )


def _is_authority(cert: x509.Certificate) -> bool:
    """Определяет признак центра сертификации по базовым ограничениям."""
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def find_cert_in_windows_store(
    store_name: str = "MY",
    expected_public_key: Any | None = None,
    subject_cn: str | None = None,
    issuer_cn: str | None = None,
    is_ca: bool | None = None,
) -> tuple[str, x509.Certificate] | None:
    """Находит первый действующий сертификат с заданными именами, ролью и ключом."""
    if sys.platform != "win32":
        return None
    now = datetime.datetime.now(datetime.UTC)
    expected = public_key_der(expected_public_key) if expected_public_key is not None else None
    try:
        with closing(_store_records(store_name)) as records:
            for data in records:
                try:
                    cert = x509.load_der_x509_certificate(data)
                    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
                        continue
                    if is_ca is not None and _is_authority(cert) != is_ca:
                        continue
                    if expected is not None and public_key_der(cert.public_key()) != expected:
                        continue
                    if _matches_name(cert.subject, subject_cn) and _matches_name(cert.issuer, issuer_cn):
                        return cert.public_bytes(serialization.Encoding.PEM).decode("ascii"), cert
                except (ValueError, UnsupportedAlgorithm, x509.DuplicateExtension):
                    continue
    except (OSError, AttributeError, ctypes.ArgumentError):
        return None
    return None


def find_root_ca_in_windows_store(
    expected_issuer_cn: str | None = None,
) -> tuple[str, x509.Certificate] | None:
    """
    Ищет доверенный корневой сертификат Root CA в системном хранилище Windows 'ROOT'.
    """
    target_cn = expected_issuer_cn or "Financial AI Agent Root CA"
    result = find_cert_in_windows_store(store_name="ROOT", subject_cn=target_cn, is_ca=True)
    if result:
        return result

    if not expected_issuer_cn:
        result = find_cert_in_windows_store(store_name="ROOT", subject_cn="Root CA", is_ca=True)
        if result:
            return result
    return None


def find_client_cert_in_windows_store(
    expected_public_key: Any | None = None, subject_cn: str | None = None
) -> tuple[str, x509.Certificate] | None:
    """
    Ищет клиентский сертификат администратора в системном хранилище Windows 'MY' (Личные).
    """
    if expected_public_key is not None:
        result = find_cert_in_windows_store(store_name="MY", expected_public_key=expected_public_key, is_ca=False)
        if result:
            return result

    candidates = (
        [subject_cn]
        if subject_cn
        else [
            "superadmin-workstation",
            "admin_client",
            "Financial AI Agent Workstation",
            "admin_operator",
        ]
    )
    for cand in candidates:
        if cand:
            result = find_cert_in_windows_store(store_name="MY", subject_cn=cand, is_ca=False)
            if result:
                return result

    return None


def export_windows_cert_to_cache(pem_data: str, filename: str) -> str:
    """
    Сохраняет PEM-сертификат в защищенную локальную директорию кэша (%LOCALAPPDATA%/FinancialAgent/certs/).
    Возвращает абсолютный путь к файлу сертификата на диске для requests / caddy.
    """
    custom_cache = os.getenv("FINANCIAL_AGENT_CERTS_CACHE_DIR")
    if custom_cache:
        cache_dir = custom_cache
    elif sys.platform == "win32":
        base_dir = os.getenv("LOCALAPPDATA") or os.getenv("APPDATA") or tempfile.gettempdir()
        cache_dir = os.path.join(base_dir, "FinancialAgent", "certs")
    else:
        base_dir = os.path.expanduser("~/.financial_agent")
        cache_dir = os.path.join(base_dir, "FinancialAgent", "certs")

    try:
        os.makedirs(cache_dir, exist_ok=True)
    except OSError:
        cache_dir = os.path.join(tempfile.gettempdir(), "FinancialAgent", "certs")
        os.makedirs(cache_dir, exist_ok=True)

    target_path = os.path.join(cache_dir, filename)
    with open(target_path, "w", encoding="utf-8") as f:
        f.write(pem_data.strip() + "\n")

    if hasattr(os, "chmod") and sys.platform != "win32":
        try:
            os.chmod(target_path, 0o600)
        except Exception:
            pass

    return target_path
