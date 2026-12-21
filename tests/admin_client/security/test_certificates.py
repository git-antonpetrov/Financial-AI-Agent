"""Проверяет выбор и проверку сертификатов Windows."""

import os
from collections.abc import Iterator
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from src.admin.client.backend.platforms import security as platform
from src.admin.client.backend.platforms.windows import certificate_store
from src.admin.client.backend.security.certificates import (
    CertificateValidationError,
    WindowsCertificateStoreError,
    export_windows_cert_to_cache,
    resolve_and_validate_client_certificate,
)
from src.admin.client.backend.security.certificates import (
    store as windows_store,
)
from tests.helpers.crypto_material import create_test_ca_and_client_cert


@pytest.fixture
def certificate_pair():
    """Генерирует легитимный Root CA и подписанный им клиентский сертификат с закрытым ключом."""
    ca_pem, cli_pem, cli_key = create_test_ca_and_client_cert()
    return {
        "ca_pem": ca_pem,
        "cert_pem": cli_pem,
        "private_key": cli_key,
    }


@pytest.mark.parametrize("wrong_root", [True, False], ids=["other-ca", "other-key"])
def test_certificate_must_match_both_root_and_key(certificate_pair, wrong_root: bool) -> None:
    """Отклоняет чужой корневой сертификат и несоответствие ключу устройства по отдельности."""
    other_ca, _, other_key = create_test_ca_and_client_cert()
    with pytest.raises(CertificateValidationError):
        resolve_and_validate_client_certificate(
            cert_pem=certificate_pair["cert_pem"],
            ca_cert_pem=other_ca if wrong_root else certificate_pair["ca_pem"],
            expected_public_key=(certificate_pair["private_key"] if wrong_root else other_key).public_key(),
        )


def test_windows_certificate_store_export_to_cache(certificate_pair):
    """Проверяет корректный экспорт сертификата из хранилища Windows в защищенный локальный кэш."""
    cached_file = export_windows_cert_to_cache(certificate_pair["cert_pem"], "test_exported_cert.crt")
    assert os.path.exists(cached_file)
    try:
        with open(cached_file, "r", encoding="utf-8") as f:
            content = f.read()
        assert content.strip() == certificate_pair["cert_pem"].strip()
    finally:
        if os.path.exists(cached_file):
            os.remove(cached_file)


def test_resolve_and_validate_client_certificate_from_windows_store_mock(certificate_pair):
    """Проверяет прозрачное разрешение сертификатов из Windows Store при отсутствии файлов на диске."""
    cli_cert_obj = x509.load_pem_x509_certificate(certificate_pair["cert_pem"].encode("utf-8"))
    ca_cert_obj = x509.load_pem_x509_certificate(certificate_pair["ca_pem"].encode("utf-8"))

    with patch("src.admin.client.backend.security.certificates.validation.find_certificate_file", return_value=None):
        with patch(
            "src.admin.client.backend.security.certificates.validation.find_client_cert_in_windows_store",
            return_value=(certificate_pair["cert_pem"], cli_cert_obj),
        ):
            with patch(
                "src.admin.client.backend.security.certificates.validation.find_root_ca_in_windows_store",
                return_value=(certificate_pair["ca_pem"], ca_cert_obj),
            ):
                pem, cert = resolve_and_validate_client_certificate(
                    cert_path=None, ca_cert_path=None, expected_public_key=certificate_pair["private_key"].public_key()
                )
                assert pem.strip() == certificate_pair["cert_pem"].strip()
                assert cert.subject == cli_cert_obj.subject


def test_resolve_and_validate_client_certificate_raises_when_missing_in_windows_store():
    """Проверяет выброс понятного WindowsCertificateStoreError, если сертификат отсутствует в certmgr.msc и на диске."""
    with patch("src.admin.client.backend.security.certificates.validation.find_certificate_file", return_value=None):
        with patch(
            "src.admin.client.backend.security.certificates.validation.find_client_cert_in_windows_store",
            return_value=None,
        ):
            with pytest.raises(WindowsCertificateStoreError) as exc_info:
                resolve_and_validate_client_certificate(cert_path=None)
            err_msg = str(exc_info.value)
            assert "certmgr.msc" in err_msg
            assert "Личные" in err_msg
            assert "admin_client.crt" in err_msg


def test_resolve_and_validate_client_certificate_raises_when_root_ca_missing_in_windows_store(certificate_pair):
    """Проверяет выброс WindowsCertificateStoreError, если Root CA отсутствует в certmgr.msc и на диске."""
    with patch("src.admin.client.backend.security.certificates.validation.find_certificate_file", return_value=None):
        with patch(
            "src.admin.client.backend.security.certificates.validation.find_root_ca_in_windows_store", return_value=None
        ):
            with pytest.raises(WindowsCertificateStoreError) as exc_info:
                resolve_and_validate_client_certificate(
                    cert_pem=certificate_pair["cert_pem"], ca_cert_path=None, ca_cert_pem=None
                )
            err_msg = str(exc_info.value)
            assert "certmgr.msc" in err_msg
            assert "Доверенные корневые центры сертификации" in err_msg
            assert "ca.crt" in err_msg


def test_windows_store_selects_matching_certificates(monkeypatch: pytest.MonkeyPatch, certificate_pair: dict) -> None:
    """Проверяет разбор DER, выбор хранилища, имени, роли CA и открытого ключа."""
    ca = x509.load_pem_x509_certificate(certificate_pair["ca_pem"].encode())
    client = x509.load_pem_x509_certificate(certificate_pair["cert_pem"].encode())
    _, other_pem, _ = create_test_ca_and_client_cert(cn="another-workstation")
    other = x509.load_pem_x509_certificate(other_pem.encode())

    def records(store_name: str) -> Iterator[bytes]:
        stores = {"ROOT": (client, ca), "MY": (ca, other, client)}
        yield b"invalid"
        for cert in stores[store_name]:
            yield cert.public_bytes(Encoding.DER)

    monkeypatch.setattr(platform, "is_windows", lambda: True)
    monkeypatch.setattr(certificate_store, "_store_records", records)
    assert windows_store.find_root_ca_in_windows_store() == (certificate_pair["ca_pem"], ca)
    assert windows_store.find_client_cert_in_windows_store() == (certificate_pair["cert_pem"], client)
    match = windows_store.find_client_cert_in_windows_store(expected_public_key=other.public_key())
    assert match == (other_pem, other)
    assert windows_store.find_cert_in_windows_store("MY", subject_cn="workstation", is_ca=True) is None
    assert windows_store.find_cert_in_windows_store("MY", expected_public_key=ca.public_key(), is_ca=False) is None
