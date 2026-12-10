"""Проверяет офлайн-выпуск сертификатов Windows из CSR."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
import hashlib
import os
from pathlib import Path
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID
import pytest

from src.pki.core import RootCAEngine
from src.pki.issue_admin_device import MAX_CSR_BYTES, DeviceIssuanceError, issue_admin_device


TEST_CA_PASSPHRASE = "test-root-ca-passphrase"
PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def signing_ca(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> RootCAEngine:
    """Создаёт изолированный Root CA с временным тестовым ключом."""
    monkeypatch.setenv("ROOT_CA_PASSPHRASE", TEST_CA_PASSPHRASE)
    ca = RootCAEngine(tmp_path / "root", key_size=2048)
    ca.initialize()
    return ca


def _request(
    extension: x509.ExtensionType | None = None,
    private_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | None = None,
) -> x509.CertificateSigningRequest:
    """Формирует подписанный CSR с ключом тестового устройства."""
    key = private_key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Windows device")])
    )
    if extension is not None:
        builder = builder.add_extension(extension, critical=False)
    return builder.sign(key, hashes.SHA256())


def _der_and_fingerprint(request: x509.CertificateSigningRequest) -> tuple[bytes, str]:
    """Кодирует CSR в DER и рассчитывает отпечаток для одобрения."""
    der = request.public_bytes(serialization.Encoding.DER)
    return der, hashlib.sha256(der).hexdigest()


def test_offline_cli_issues_leaf_certificate_to_approved_windows_key(signing_ca: RootCAEngine) -> None:
    """Подписывает одобренный ключ, сохраняет профиль mTLS и выдаёт только сертификат."""
    request = _request(x509.SubjectAlternativeName([x509.DNSName("ignored.example.test")]))
    _, fingerprint = _der_and_fingerprint(request)
    result = subprocess.run(
        [sys.executable, "-m", "src.pki.issue_admin_device", "--approved-sha256", fingerprint.upper()],
        input=request.public_bytes(serialization.Encoding.PEM),
        env={**os.environ, "ROOT_CA_DATA_DIR": str(signing_ca.data_dir)},
        cwd=PROJECT_ROOT,
        capture_output=True,
        check=True,
        timeout=20,
    )
    certificate = x509.load_pem_x509_certificate(result.stdout)
    certificate.verify_directly_issued_by(signing_ca.get_ca_cert())
    assert certificate.public_key().public_numbers() == request.public_key().public_numbers()
    assert certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "superadmin-workstation"
    assert certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)[0].value == "admin_operator"
    assert not certificate.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca
    key_usage = certificate.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    assert key_usage.digital_signature and not key_usage.key_cert_sign and not key_usage.crl_sign
    assert list(certificate.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value) == [
        ExtendedKeyUsageOID.CLIENT_AUTH,
    ]
    with pytest.raises(x509.ExtensionNotFound):
        certificate.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    assert certificate.not_valid_after_utc <= datetime.now(UTC) + timedelta(days=90)
    assert certificate.not_valid_after_utc <= signing_ca.get_ca_cert().not_valid_after_utc
    assert not result.stderr
    assert result.stdout == certificate.public_bytes(serialization.Encoding.PEM)
    assert signing_ca.serial_path.read_text(encoding="utf-8").strip() == "2"


def test_repeat_and_parallel_requests_keep_single_issued_certificate(signing_ca: RootCAEngine) -> None:
    """Возвращает один выпуск после конкурентных повторов и обновляет только по новому CSR."""
    der, approval = _der_and_fingerprint(_request())
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [
            pool.submit(issue_admin_device, der, approval, signing_ca.data_dir)
            for _ in range(2)
        ]
        first, repeated = [future.result(timeout=15) for future in results]
    assert repeated == first
    old_serial = x509.load_pem_x509_certificate(first).serial_number
    signing_ca.revoke_serial(old_serial)
    with pytest.raises(DeviceIssuanceError, match="отозван"):
        issue_admin_device(der, approval, signing_ca.data_dir)
    new_der, new_approval = _der_and_fingerprint(_request())
    new_cert = issue_admin_device(new_der, new_approval, signing_ca.data_dir)
    assert x509.load_pem_x509_certificate(new_cert).serial_number != old_serial


def test_offline_issuance_rejects_unapproved_or_invalid_requests(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Останавливает обработку до чтения Root CA при неверном запросе."""
    monkeypatch.delenv("ROOT_CA_PASSPHRASE", raising=False)
    ca_dir = tmp_path / "missing-root"
    der, _ = _der_and_fingerprint(_request())
    with pytest.raises(DeviceIssuanceError, match="не совпадает"):
        issue_admin_device(der, "0" * 64, ca_dir)
    bad_signature_der = der[:-1] + bytes([der[-1] ^ 1])
    with pytest.raises(DeviceIssuanceError, match="Подпись CSR недействительна"):
        issue_admin_device(bad_signature_der, hashlib.sha256(bad_signature_der).hexdigest(), ca_dir)
    with pytest.raises(DeviceIssuanceError, match="Размер CSR"):
        issue_admin_device(b"X" * (MAX_CSR_BYTES + 1), "0" * 64, ca_dir)
    assert not ca_dir.exists()


@pytest.mark.parametrize(
    ("extension", "reason"),
    [
        (x509.BasicConstraints(ca=True, path_length=0), "удостоверяющего центра"),
        (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), "отличное от ClientAuth"),
    ],
)
def test_offline_issuance_rejects_privileged_csr_extensions(
    extension: x509.ExtensionType,
    reason: str,
    tmp_path: Path,
) -> None:
    """Отклоняет запрос дополнительных полномочий даже с верным отпечатком."""
    der, approval = _der_and_fingerprint(_request(extension))
    with pytest.raises(DeviceIssuanceError, match=reason):
        issue_admin_device(der, approval, tmp_path)


def test_offline_issuance_rejects_unsupported_key(tmp_path: Path) -> None:
    """Отклоняет ключ вне согласованного с Windows RSA-профиля."""
    der, approval = _der_and_fingerprint(_request(private_key=ec.generate_private_key(ec.SECP256R1())))
    with pytest.raises(DeviceIssuanceError, match="RSA-ключ"):
        issue_admin_device(der, approval, tmp_path)
