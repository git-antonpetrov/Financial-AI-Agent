"""Проверяет изоляцию и повторяемость продления сертификатов Windows."""

import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
import socket
import sys
from threading import Thread

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pytest
import yaml

from src.pki.core import CertificateIssuer, RootCAEngine
from src.pki.core.cert_issuer import admin_device_subject
from src.pki.issue_admin_device import issue_admin_device
from src.pki.renew_admin_device import CA_COMMON_NAME, RenewalError, RenewalIssuer, _RenewalSocket


PROJECT = Path(__file__).resolve().parents[2]


@pytest.fixture()
def workspace(tmp_path: Path) -> tuple[RootCAEngine, Path, Path]:
    """Подготавливает три отдельных временных тома и учебный CA платформы."""
    project_ca = RootCAEngine(tmp_path / "project", passphrase="test-pki-passphrase", key_size=2048)
    project_ca.initialize()
    private_dir = tmp_path / "private"
    private_dir.mkdir()
    public_dir = tmp_path / "public"
    public_dir.mkdir()
    return project_ca, private_dir, public_dir / "ca.crt"


def _new_key() -> rsa.RSAPrivateKey:
    """Создаёт учебный RSA-ключ рабочей станции."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _request(key: rsa.RSAPrivateKey) -> x509.CertificateSigningRequest:
    """Подписывает PKCS#10 учебным ключом."""
    return x509.CertificateSigningRequestBuilder().subject_name(admin_device_subject()).sign(key, hashes.SHA256())


def _proof(
    old_key: rsa.RSAPrivateKey, old: x509.Certificate, request: x509.CertificateSigningRequest,
) -> bytes:
    """Связывает отпечатки сертификата и DER-запроса с действующим ключом."""
    leaf_sha = old.fingerprint(hashes.SHA256()).hex()
    csr_sha = sha256(request.public_bytes(serialization.Encoding.DER)).hexdigest()
    message = f"FIAA-ADMIN-DEVICE-RENEWAL-V1\n{leaf_sha}\n{csr_sha}".encode("ascii")
    return old_key.sign(
        message, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH), hashes.SHA256()
    )


def _initial_leaf(project_ca: RootCAEngine, key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch) -> x509.Certificate:
    """Получает исходный сертификат через штатный офлайн-выпуск с одобренным CSR."""
    monkeypatch.setenv("ROOT_CA_PASSPHRASE", project_ca.passphrase)
    csr = _request(key).public_bytes(serialization.Encoding.DER)
    pem = issue_admin_device(csr, sha256(csr).hexdigest(), project_ca.data_dir)
    return x509.load_pem_x509_certificate(pem)


def test_duplicate_signer_requests_and_restart_keep_one_successor(
    workspace: tuple[RootCAEngine, Path, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Повторяет один выпуск после сетевого сбоя, перезапуска и конкурентного запроса."""
    project_ca, private_dir, public_path = workspace
    signer = RenewalIssuer(private_dir, public_path, project_ca.cert_path)
    old_key, new_key = _new_key(), _new_key()
    old = _initial_leaf(project_ca, old_key, monkeypatch)
    request = _request(new_key)
    args = (old.public_bytes(serialization.Encoding.DER), request.public_bytes(serialization.Encoding.PEM),
            _proof(old_key, old, request))
    now = old.not_valid_after_utc - timedelta(days=15)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(signer.renew, *args, now=now) for _ in range(2)]
        first, duplicate = [future.result(timeout=15) for future in futures]
    assert duplicate == first

    restarted = RenewalIssuer(private_dir, public_path, project_ca.cert_path)
    assert restarted.renew(*args, now=now + timedelta(minutes=1)) == first
    issuer = x509.load_pem_x509_certificate(first["issuer_pem"].encode("ascii"))
    successor = x509.load_pem_x509_certificate(first["certificate_pem"].encode("ascii"))
    successor.verify_directly_issued_by(issuer)
    with pytest.raises(ValueError):
        successor.verify_directly_issued_by(project_ca.get_ca_cert())
    assert issuer.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == CA_COMMON_NAME
    assert issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length == 0
    assert list(issuer.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [
        ExtendedKeyUsageOID.CLIENT_AUTH,
    ]
    assert successor.public_key() == new_key.public_key()
    assert successor.not_valid_after_utc > old.not_valid_after_utc
    assert public_path.read_bytes() == first["issuer_pem"].encode("ascii")
    assert list(public_path.parent.iterdir()) == [public_path]

    next_csr = _request(_new_key())
    with pytest.raises(RenewalError, match="conflict"):
        restarted.renew(
            args[0], next_csr.public_bytes(serialization.Encoding.PEM), _proof(old_key, old, next_csr), now=now,
        )
    next_result = restarted.renew(
        successor.public_bytes(serialization.Encoding.DER),
        next_csr.public_bytes(serialization.Encoding.PEM),
        _proof(new_key, successor, next_csr),
        now=successor.not_valid_after_utc - timedelta(days=1),
    )
    assert next_result["issuer_pem"] == first["issuer_pem"]
    assert next_result["certificate_pem"] != first["certificate_pem"]


def test_signer_refuses_expired_early_wrong_key_and_legacy_certificates(
    workspace: tuple[RootCAEngine, Path, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ограничивает продление сроком, исходным профилем и владением обоими ключами."""
    project_ca, private_dir, public_path = workspace
    signer = RenewalIssuer(private_dir, public_path, project_ca.cert_path)
    old_key = _new_key()
    old = _initial_leaf(project_ca, old_key, monkeypatch)
    request = _request(_new_key())
    old_der = old.public_bytes(serialization.Encoding.DER)
    csr = request.public_bytes(serialization.Encoding.PEM)
    proof = _proof(old_key, old, request)
    with pytest.raises(RenewalError, match="outside_window"):
        signer.renew(old_der, csr, proof, now=old.not_valid_after_utc - timedelta(days=16))
    with pytest.raises(RenewalError, match="invalid"):
        signer.renew(old_der, csr, proof, now=old.not_valid_after_utc)
    now = old.not_valid_after_utc - timedelta(days=1)
    with pytest.raises(InvalidSignature):
        signer.renew(old_der, csr, _proof(_new_key(), old, request), now=now)
    old_csr = _request(old_key)
    with pytest.raises(RenewalError, match="invalid"):
        signer.renew(old_der, old_csr.public_bytes(serialization.Encoding.PEM), _proof(old_key, old, old_csr), now=now)

    legacy, legacy_key = CertificateIssuer(project_ca).issue_certificate(
        "superadmin-workstation", role="admin_operator", san_dns_names=["localhost"], is_server=False, is_client=True,
    )
    with pytest.raises(RenewalError, match="invalid"):
        signer.renew(
            legacy.public_bytes(serialization.Encoding.DER), csr, _proof(legacy_key, legacy, request), now=now,
        )


@pytest.mark.skipif(sys.platform != "linux", reason="Unix-сокет сервиса используется в Linux-контейнере")
def test_renewal_protocol_over_unix_socket(
    workspace: tuple[RootCAEngine, Path, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Передаёт сертификат, CSR и подпись через фактический NDJSON Unix-транспорт."""
    project_ca, private_dir, public_path = workspace
    issuer = RenewalIssuer(private_dir, public_path, project_ca.cert_path)
    key = _new_key()
    old_leaf = _initial_leaf(project_ca, key, monkeypatch)
    csr = _request(_new_key())
    address = private_dir / "issuer.sock"
    with _RenewalSocket(address, issuer) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(5)
                client.connect(str(address))
                data = {
                    "certificate_der": base64.b64encode(old_leaf.public_bytes(serialization.Encoding.DER)).decode(),
                    "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
                    "proof": base64.b64encode(_proof(key, old_leaf, csr)).decode(),
                }
                client.sendall(json.dumps(data).encode() + b"\n")
                with client.makefile("rb") as response:
                    assert json.loads(response.readline()) == {"error": "outside_window"}
        finally:
            server.shutdown()
            thread.join(timeout=5)


def test_compose_exposes_only_public_ca_and_backend_socket() -> None:
    """Исключает общий CA-том, сеть и доступ других сервисов к приватному ключу."""
    services = yaml.safe_load((PROJECT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    issuer = services["admin-device-renewal"]
    assert issuer["network_mode"] == "none"
    assert issuer["read_only"] is True
    assert "root_ca_data" not in " ".join(issuer["volumes"])
    users = {
        name: [volume for volume in service.get("volumes", []) if str(volume).startswith("admin_device_renewal_")]
        for name, service in services.items()
    }
    assert {name for name, mounts in users.items() if mounts} == {"admin-device-renewal", "app-server", "caddy-app"}
    assert users["caddy-app"] == ["admin_device_renewal_ca:/etc/caddy/admin-device-renewal:ro"]
    assert set(users["app-server"]) == {
        "admin_device_renewal_socket:/run/admin-device-renewal:ro",
        "admin_device_renewal_ca:/run/admin-device-renewal-ca:ro",
    }
