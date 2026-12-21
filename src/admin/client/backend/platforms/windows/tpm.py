"""Использует аппаратный TPM через Windows CNG."""

import base64
import hashlib
import struct
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ...security.certificates import (
    find_client_cert_in_windows_store,
    resolve_and_validate_client_certificate,
)
from ...security.credentials import EnrollmentError


def _choose_rsa_bits(minimum: int, maximum: int, increment: int) -> int:
    """Выбирает длину RSA в пределах профиля устройства и возможностей TPM."""
    for bits in (3072, 2048, 4096):
        if minimum <= bits <= maximum and (bits == minimum or increment and (bits - minimum) % increment == 0):
            return bits
    raise EnrollmentError("TPM не поддерживает требуемую длину RSA для сертификата устройства.")


def rsa_bits() -> int:
    """Запрашивает Lengths у временного дескриптора без имени и финализации ключа."""
    import ctypes
    from ctypes import wintypes

    if not HardwareSigningBridge.is_tpm_available():
        raise EnrollmentError("Недоступен провайдер TPM 2.0 (CNG).")
    ncrypt = ctypes.windll.ncrypt
    provider = wintypes.HANDLE()
    key = wintypes.HANDLE()
    try:
        name = HardwareSigningBridge.MS_PLATFORM_CRYPTO_PROVIDER
        if ncrypt.NCryptOpenStorageProvider(ctypes.byref(provider), name, 0):
            raise EnrollmentError("Не удалось открыть провайдер TPM.")
        if ncrypt.NCryptCreatePersistedKey(provider, ctypes.byref(key), "RSA", None, 0, 0):
            raise EnrollmentError("Недоступен аппаратный RSA в TPM.")
        sizes = (wintypes.DWORD * 4)()
        count = wintypes.DWORD()
        status = ncrypt.NCryptGetProperty(key, "Lengths", sizes, ctypes.sizeof(sizes), ctypes.byref(count), 0)
        if status or count.value != ctypes.sizeof(sizes):
            raise EnrollmentError("Не удалось проверить допустимые длины ключей RSA в TPM.")
        return _choose_rsa_bits(sizes[0], sizes[1], sizes[2])
    finally:
        if key.value:
            ncrypt.NCryptFreeObject(key)
        if provider.value:
            ncrypt.NCryptFreeObject(provider)


class HardwareSigningBridge:
    """
    Мост к аппаратному модулю безопасности TPM 2.0 через Windows CNG API (ncrypt.dll).
    Обеспечивает создание и использование неэкспортируемых ключей с биометрической авторизацией
    и криптографическое подписание в соответствии со спецификацией Zero-Trust PKI.
    """

    MS_PLATFORM_CRYPTO_PROVIDER = "Microsoft Platform Crypto Provider"

    # Флаги Windows CNG
    NCRYPT_SILENT_FLAG = 0x00000040
    BCRYPT_PAD_PKCS1 = 0x00000002
    BCRYPT_PAD_PSS = 0x00000008

    def __init__(
        self,
        key_name: str = "FinancialAI_Admin_TPM_Key",
        require_biometrics: bool = False,
        cert_path: str | None = None,
        cert_pem: str | None = None,
        ca_cert_path: str | None = None,
        auto_create_key: bool = True,
    ):
        self.key_name = key_name
        self.require_biometrics = require_biometrics
        self.cert_path = cert_path
        self._cert_pem = cert_pem
        self.ca_cert_path = ca_cert_path
        self.auto_create_key = auto_create_key

        self._is_windows = sys.platform == "win32"
        self._provider_handle = None
        self._key_handle = None
        self._cached_public_key_pem: str | None = None

        if not self._is_windows:
            raise RuntimeError("HardwareSigningBridge (TPM 2.0 / CNG) доступен только на платформе Windows")

        self._init_tpm_key()

    @classmethod
    def is_tpm_available(cls) -> bool:
        """Проверяет, доступен ли чип TPM 2.0 и провайдер Microsoft Platform Crypto Provider."""
        if sys.platform != "win32":
            return False
        try:
            import ctypes
            from ctypes import wintypes

            device = (wintypes.DWORD * 4)()
            if ctypes.windll.tbs.Tbsi_GetDeviceInfo(ctypes.sizeof(device), device) or device[1] != 2:
                return False
            ncrypt = ctypes.windll.ncrypt
            h_prov = wintypes.HANDLE()
            status = ncrypt.NCryptOpenStorageProvider(ctypes.byref(h_prov), cls.MS_PLATFORM_CRYPTO_PROVIDER, 0)
            if status == 0 and h_prov.value:
                ncrypt.NCryptFreeObject(h_prov)
                return True
            return False
        except Exception:
            return False

    def _init_tpm_key(self) -> None:
        """Инициализирует или открывает существующий неэкспортируемый ключ в чипе TPM 2.0."""
        import ctypes
        from ctypes import wintypes

        ncrypt = getattr(ctypes.windll, "ncrypt", None)
        if not ncrypt:
            raise RuntimeError("Системная библиотека ncrypt.dll недоступна")

        h_prov = wintypes.HANDLE()
        status = ncrypt.NCryptOpenStorageProvider(ctypes.byref(h_prov), self.MS_PLATFORM_CRYPTO_PROVIDER, 0)
        if status != 0 or not h_prov.value:
            err_code = hex(status if status >= 0 else (1 << 32) + status)
            raise RuntimeError(f"Не удалось открыть Microsoft Platform Crypto Provider (TPM 2.0), статус: {err_code}")
        self._provider_handle = h_prov

        h_key = wintypes.HANDLE()
        flags = self.NCRYPT_SILENT_FLAG if not self.require_biometrics else 0
        open_status = ncrypt.NCryptOpenKey(self._provider_handle, ctypes.byref(h_key), self.key_name, 0, flags)

        if open_status == 0 and h_key.value:
            self._key_handle = h_key
            return

        # Только NTE_BAD_KEYSET означает отсутствие сохранённого ключа.
        if not self.auto_create_key or (open_status & 0xFFFFFFFF) != 0x80090016:
            err_code = hex(open_status if open_status >= 0 else (1 << 32) + open_status)
            raise RuntimeError(f"Аппаратный ключ '{self.key_name}' не найден в TPM 2.0, код: {err_code}")

        create_status = ncrypt.NCryptCreatePersistedKey(
            self._provider_handle, ctypes.byref(h_key), "RSA", self.key_name, 0, 0
        )
        if create_status != 0 or not h_key.value:
            err_code = hex(create_status if create_status >= 0 else (1 << 32) + create_status)
            raise RuntimeError(f"Не удалось создать аппаратный ключ в TPM 2.0, статус: {err_code}")

        # Установка длины ключа: 2048 бит
        key_length = ctypes.c_ulong(2048)
        if ncrypt.NCryptSetProperty(h_key, "Length", ctypes.byref(key_length), ctypes.sizeof(key_length), 0):
            ncrypt.NCryptFreeObject(h_key)
            raise RuntimeError("Провайдер TPM не принял длину ключа RSA.")

        # Политика экспорта: 0 (NCRYPT_ALLOW_EXPORT_NONE — закрытый ключ аппаратный и неэкспортируемый)
        export_policy = ctypes.c_ulong(0)
        if ncrypt.NCryptSetProperty(
            h_key,
            "Export Policy",
            ctypes.byref(export_policy),
            ctypes.sizeof(export_policy),
            0,
        ):
            ncrypt.NCryptFreeObject(h_key)
            raise RuntimeError("Провайдер TPM не подтвердил запрет экспорта ключа.")

        # Финализация ключа внутри TPM
        fin_status = ncrypt.NCryptFinalizeKey(h_key, 0)
        if fin_status != 0:
            ncrypt.NCryptFreeObject(h_key)
            err_code = hex(fin_status if fin_status >= 0 else (1 << 32) + fin_status)
            raise RuntimeError(f"Ошибка финализации аппаратного ключа TPM 2.0: {err_code}")

        self._key_handle = h_key

    def sign_digest(self, canonical_bytes: bytes, scheme: str = "PSS") -> str:
        """
        Вычисляет аппаратную цифровую подпись данных в микрочипе TPM 2.0.

        Аргументы:
            canonical_bytes: Байты данных для подписания.
            scheme: Схема подписания, PSS или PKCS1.

        Возвращает:
            Цифровая подпись в кодировке Base64.
        """
        if not self._key_handle:
            raise RuntimeError("Аппаратный ключ TPM не инициализирован")

        import ctypes
        from ctypes import wintypes

        ncrypt = ctypes.windll.ncrypt
        hash_digest = hashlib.sha256(canonical_bytes).digest()

        class BCRYPT_PSS_PADDING_INFO(ctypes.Structure):
            _fields_ = [("pszAlgId", wintypes.LPCWSTR), ("cbSalt", wintypes.DWORD)]

        class BCRYPT_PKCS1_PADDING_INFO(ctypes.Structure):
            _fields_ = [("pszAlgId", wintypes.LPCWSTR)]

        if scheme.upper() == "PKCS1":
            pad_info = BCRYPT_PKCS1_PADDING_INFO("SHA256")
            pad_ptr = ctypes.byref(pad_info)
            pad_flag = self.BCRYPT_PAD_PKCS1
        else:
            pad_info = BCRYPT_PSS_PADDING_INFO("SHA256", 32)
            pad_ptr = ctypes.byref(pad_info)
            pad_flag = self.BCRYPT_PAD_PSS

        sig_len = wintypes.DWORD(0)
        status = ncrypt.NCryptSignHash(
            self._key_handle,
            pad_ptr,
            hash_digest,
            len(hash_digest),
            None,
            0,
            ctypes.byref(sig_len),
            pad_flag,
        )
        if status != 0 or sig_len.value == 0:
            err_code = hex(status if status >= 0 else (1 << 32) + status)
            raise RuntimeError(f"Ошибка вычисления размера подписи в TPM 2.0: {err_code}")

        sig_buf = (ctypes.c_ubyte * sig_len.value)()
        status2 = ncrypt.NCryptSignHash(
            self._key_handle,
            pad_ptr,
            hash_digest,
            len(hash_digest),
            sig_buf,
            sig_len.value,
            ctypes.byref(sig_len),
            pad_flag,
        )
        if status2 != 0:
            err_code = hex(status2 if status2 >= 0 else (1 << 32) + status2)
            raise RuntimeError(f"Ошибка вычисления аппаратной цифровой подписи TPM 2.0: {err_code}")

        return base64.b64encode(bytes(sig_buf)).decode("ascii")

    def get_public_key_pem(self) -> str:
        """Возвращает открытый ключ аппаратного модуля TPM в формате PEM."""
        if self._cached_public_key_pem:
            return self._cached_public_key_pem

        if not self._key_handle:
            raise RuntimeError("Аппаратный ключ TPM не инициализирован")

        import ctypes
        from ctypes import wintypes

        ncrypt = ctypes.windll.ncrypt

        cb_out = wintypes.DWORD(0)
        status = ncrypt.NCryptExportKey(self._key_handle, 0, "RSAPUBLICBLOB", None, None, 0, ctypes.byref(cb_out), 0)
        if status != 0 or cb_out.value == 0:
            err_code = hex(status if status >= 0 else (1 << 32) + status)
            raise RuntimeError(f"Ошибка запроса размера публичного ключа из TPM 2.0: {err_code}")

        buf = (ctypes.c_ubyte * cb_out.value)()
        status2 = ncrypt.NCryptExportKey(
            self._key_handle,
            0,
            "RSAPUBLICBLOB",
            None,
            buf,
            cb_out.value,
            ctypes.byref(cb_out),
            0,
        )
        if status2 != 0:
            err_code = hex(status2 if status2 >= 0 else (1 << 32) + status2)
            raise RuntimeError(f"Ошибка экспорта публичного ключа из TPM 2.0: {err_code}")

        blob = bytes(buf)
        _, _, exp_len, mod_len, _, _ = struct.unpack("<IIIIII", blob[:24])
        exp_bytes = blob[24 : 24 + exp_len]
        mod_bytes = blob[24 + exp_len : 24 + exp_len + mod_len]

        e = int.from_bytes(exp_bytes, "big")
        n = int.from_bytes(mod_bytes, "big")

        pub_numbers = rsa.RSAPublicNumbers(e, n)
        pub_key = pub_numbers.public_key()
        pem = pub_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

        self._cached_public_key_pem = pem
        return pem

    def get_certificate_pem(self) -> str:
        """Возвращает X.509 сертификат оператора в формате PEM, соответствующий аппаратному ключу."""
        if self._cert_pem:
            return self._cert_pem

        win_cert = self._find_cert_in_windows_store()
        if win_cert:
            self._cert_pem = win_cert
            return win_cert

        tpm_pub_key = serialization.load_pem_public_key(self.get_public_key_pem().encode("utf-8"))
        pem_data, _ = resolve_and_validate_client_certificate(
            cert_path=self.cert_path,
            cert_pem=None,
            ca_cert_path=self.ca_cert_path,
            expected_public_key=tpm_pub_key,
        )
        self._cert_pem = pem_data
        return pem_data

    def _find_cert_in_windows_store(self) -> str | None:
        """Ищет соответствующий сертификат в системном хранилище сертификатов Windows 'MY'."""
        try:
            tpm_pub_key = serialization.load_pem_public_key(self.get_public_key_pem().encode("utf-8"))
            found = find_client_cert_in_windows_store(expected_public_key=tpm_pub_key)
            if found:
                pem_data, _ = found
                validated_pem, _ = resolve_and_validate_client_certificate(
                    cert_pem=pem_data,
                    ca_cert_path=self.ca_cert_path,
                    expected_public_key=tpm_pub_key,
                )
                return validated_pem
        except Exception:
            pass
        return None

    def close(self) -> None:
        """Освобождает дескрипторы CNG с защитой от сбоев во время выгрузки интерпретатора Python."""
        try:
            import ctypes
            import sys
        except Exception:
            return

        try:
            if getattr(sys, "platform", None) == "win32":
                windll = getattr(ctypes, "windll", None)
                ncrypt = getattr(windll, "ncrypt", None) if windll else None
                if ncrypt:
                    free_func = getattr(ncrypt, "NCryptFreeObject", None)
                    if free_func and self._key_handle:
                        try:
                            free_func(self._key_handle)
                        except Exception:
                            pass
                        self._key_handle = None
                    if free_func and self._provider_handle:
                        try:
                            free_func(self._provider_handle)
                        except Exception:
                            pass
                        self._provider_handle = None
        except Exception:
            pass
        finally:
            self._key_handle = None
            self._provider_handle = None

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
