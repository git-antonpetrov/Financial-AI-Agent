"""Читает записи CryptoAPI и доверенные корни Windows."""

import ctypes
import ssl
from collections.abc import Generator
from typing import Any


def trusted_roots() -> list[tuple[bytes, str, bool | set[str]]]:
    """Читает DER, кодировку и назначение доверенных корней."""
    return ssl.enum_certificates("ROOT")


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


def records(store_name: str) -> Generator[bytes, None, None]:
    """Преобразует ошибку вызова CryptoAPI в ошибку чтения хранилища."""
    try:
        yield from _store_records(store_name)
    except ctypes.ArgumentError as exc:
        raise OSError("Не удалось прочитать хранилище сертификатов.") from exc
