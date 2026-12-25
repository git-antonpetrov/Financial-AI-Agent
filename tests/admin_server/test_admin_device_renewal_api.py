"""Проверяет административный маршрут продления и узкое доверие рабочего места в RAG."""

import base64
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import json
import os
from importlib import import_module
from pathlib import Path
from typing import Any
from unittest.mock import Mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import HTTPException, Request
from fastapi.testclient import TestClient
import pytest

from tests.helpers.memory_redis import MemoryRedis


renewal = import_module("src.admin.servers.app.routers.device_renewal")
renewal_service = import_module("src.admin.servers.app.services.device_renewal")
security = import_module("src.admin.servers.app.security")
server = import_module("src.admin.servers.app.app")
_authorize_rag_write_certificate = import_module(
    "src.admin.servers.app.routers.document_upload"
)._authorize_rag_write_certificate


_ENDPOINT = "/api/auth/device-certificate/renew"
_NOW = datetime.now(UTC).replace(microsecond=0)


def _pem(cert: x509.Certificate) -> str:
    """Кодирует публичный сертификат в PEM."""
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _der_base64(cert: x509.Certificate) -> str:
    """Кодирует DER сертификата по контракту Caddy и X-Cert."""
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")


def _key_usage(is_ca: bool) -> x509.KeyUsage:
    """Устанавливает назначение ключа ЦС или подписи рабочего места."""
    return x509.KeyUsage(not is_ca, False, False, False, False, is_ca, is_ca, False, False)


@dataclass(frozen=True)
class Issuer:
    """Хранит временную пару открытого сертификата и закрытого ключа учебного ЦС."""

    cert: x509.Certificate
    key: rsa.RSAPrivateKey


def _issuer(common_name: str, *, dedicated: bool = False) -> Issuer:
    """Выпускает отдельный проектный или ограниченный учебный ЦС."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(_NOW - timedelta(days=20))
        .not_valid_after(_NOW + timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0 if dedicated else 2), critical=True)
        .add_extension(_key_usage(True), critical=True)
    )
    if dedicated:
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
    return Issuer(builder.sign(key, hashes.SHA256()), key)


def _leaf(
    issuer: Issuer,
    key: rsa.RSAPublicKey,
    *,
    expires_in_days: int = 7,
    legacy_san: bool = False,
) -> x509.Certificate:
    """Выпускает удостоверение Windows с профилем действующего офлайн-выпуска."""
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Financial AI Agent Platform"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "admin_operator"),
        x509.NameAttribute(NameOID.COMMON_NAME, "superadmin-workstation"),
    ])
    builder = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.cert.subject).public_key(key)
        .serial_number(x509.random_serial_number()).not_valid_before(_NOW - timedelta(days=10))
        .not_valid_after(_NOW + timedelta(days=expires_in_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()), critical=False)
    )
    if legacy_san:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
    return builder.sign(issuer.key, hashes.SHA256())


@dataclass(frozen=True)
class RenewalFixture:
    """Собирает ASGI-клиента, изолированные ЦС и проверяемую заглушку транспорта подписанта."""

    client: TestClient
    db: MemoryRedis
    root: Issuer
    issuer: Issuer
    original: rsa.RSAPrivateKey
    old: x509.Certificate
    new: x509.Certificate
    new_key: rsa.RSAPrivateKey
    crl_file: Path
    request: dict[str, str]
    signer: Mock


def _write_crl(path: Path, issuer: Issuer, revoked_serial: int | None = None) -> None:
    """Публикует фиктивный подписанный CRL с отозванным номером при необходимости."""
    builder = x509.CertificateRevocationListBuilder().issuer_name(issuer.cert.subject)
    builder = builder.last_update(_NOW - timedelta(minutes=1)).next_update(_NOW + timedelta(days=7))
    if revoked_serial is not None:
        revoked = x509.RevokedCertificateBuilder().serial_number(revoked_serial).revocation_date(_NOW).build()
        builder = builder.add_revoked_certificate(revoked)
    path.write_bytes(builder.sign(issuer.key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))


@pytest.fixture
def flow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> RenewalFixture:
    """Подключает текущие JWT/CRL/Redis локально, оставляя только signer за тестовой границей."""
    root = _issuer("Test Platform Root Authority")
    issuer = _issuer("Financial AI Agent Admin Device Renewal Authority", dedicated=True)
    old_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    new_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    old = _leaf(root, old_key.public_key())
    new = _leaf(issuer, new_key.public_key(), expires_in_days=89)
    ca_file, issuer_file, crl_file = (tmp_path / filename for filename in ("ca.crt", "renewal.crt", "ca.crl"))
    ca_file.write_text(_pem(root.cert), encoding="ascii")
    issuer_file.write_text(_pem(issuer.cert), encoding="ascii")
    _write_crl(crl_file, root)
    monkeypatch.setenv("ROOT_CA_CERT_PATH", str(ca_file))
    monkeypatch.setenv("CRL_PATH", str(crl_file))
    monkeypatch.setenv("ADMIN_DEVICE_RENEWAL_CA_PATH", str(issuer_file))
    from src.admin.servers.shared.security import mtls, x509 as chain

    monkeypatch.setattr(chain, "_trusted_root_ca_cache", root.cert)
    monkeypatch.setattr(mtls, "_revoked_certs_memory", set())
    monkeypatch.setattr(security.settings, "REQUIRE_MTLS", True)
    monkeypatch.setattr(security.settings, "ALLOWED_MTLS_SUBJECTS", ["superadmin-workstation"])
    monkeypatch.setattr(security.settings, "ALLOWED_MTLS_ISSUERS", [])
    db = MemoryRedis()
    monkeypatch.setattr(security.config, "redis_blacklist", db)
    csr = x509.CertificateSigningRequestBuilder().subject_name(old.subject).sign(new_key, hashes.SHA256())
    candidate = {"csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode("ascii"), "proof": "dGVzdA=="}
    result = renewal.DeviceRenewalResponse(certificate_pem=_pem(new), issuer_pem=_pem(issuer.cert))
    signer = Mock(return_value=result)
    monkeypatch.setattr(renewal_service, "signer_exchange", signer)
    return RenewalFixture(TestClient(server.app), db, root, issuer, old_key, old, new, new_key, crl_file, candidate, signer)


def _headers(cert: x509.Certificate, *, amr: bool = True, role: security.Role = security.Role.SUPERADMIN) -> dict:
    """Готовит подлинный тестовый JWT и метаданные Caddy из реального DER."""
    claims = {"sub": "admin", "amr": ["pwd", "otp"] if amr else ["pwd"]}
    return {
        "Authorization": f"Bearer {security.create_access_token(claims, role=role)}",
        "X-Proxy-Secret": os.environ["PROXY_APP_SECRET"],
        "X-Client-Cert-Verify": "SUCCESS",
        "X-Client-Cert-Subject": cert.subject.rfc4514_string(),
        "X-Client-Cert-Issuer": cert.issuer.rfc4514_string(),
        "X-Client-Cert-Fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "X-Client-Cert-Serial": str(cert.serial_number),
        "X-Client-Cert-Der": _der_base64(cert),
    }


def test_route_returns_validated_successor_through_signed_admin_session(flow: RenewalFixture) -> None:
    """Возвращает только согласованные PEM из выделенного ЦС и передаёт DER самого Caddy."""
    response = flow.client.post(_ENDPOINT, headers=_headers(flow.old), json=flow.request)

    assert response.status_code == 200, response.text
    assert response.json() == {"certificate_pem": _pem(flow.new), "issuer_pem": _pem(flow.issuer.cert)}
    assert response.headers["Cache-Control"] == "no-store"
    der, candidate = flow.signer.call_args.args
    assert der == _der_base64(flow.old)
    assert candidate.model_dump() == flow.request


@pytest.mark.parametrize("change", ["no_token", "old_session", "operator", "no_mtls", "proxy", "fingerprint", "serial"])
def test_route_denies_unauthenticated_or_unbound_renewal(
    flow: RenewalFixture, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """Не передаёт запрос подписанту без JWT с TOTP, разрешённой роли и точного Caddy mTLS."""
    headers = _headers(flow.old, amr=change != "old_session",
                       role=security.Role.OPERATOR if change == "operator" else security.Role.SUPERADMIN)
    if change == "no_token":
        headers.pop("Authorization")
    elif change == "no_mtls":
        monkeypatch.setattr(security.settings, "REQUIRE_MTLS", False)
    elif change == "proxy":
        headers["X-Proxy-Secret"] = "неверный".encode("utf-8").hex()
    elif change == "fingerprint":
        headers["X-Client-Cert-Fingerprint"] = "a" * 64
    elif change == "serial":
        headers["X-Client-Cert-Serial"] = str(flow.old.serial_number + 1)

    response = flow.client.post(_ENDPOINT, headers=headers, json=flow.request)

    assert response.status_code in (401, 403), response.text
    if change == "old_session":
        assert response.json() == {"detail": "device_renewal_relogin_required"}
    flow.signer.assert_not_called()


@pytest.mark.parametrize("case", ["expired", "legacy", "crl_revoked", "issuer_not_allowed"])
def test_route_denies_unusable_predecessor_or_destination_issuer(
    flow: RenewalFixture, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Сохраняет ограничения срока, офлайн-профиля, отзыва и настройки эмитентов."""
    old = flow.old
    if case == "expired":
        old = _leaf(flow.root, flow.original.public_key(), expires_in_days=-1)
    elif case == "legacy":
        old = _leaf(flow.root, flow.original.public_key(), legacy_san=True)
    elif case == "crl_revoked":
        _write_crl(flow.crl_file, flow.root, revoked_serial=old.serial_number)
    elif case == "issuer_not_allowed":
        monkeypatch.setattr(security.settings, "ALLOWED_MTLS_ISSUERS", [flow.root.cert.subject.rfc4514_string()])

    response = flow.client.post(_ENDPOINT, headers=_headers(old), json=flow.request)

    assert response.status_code == (401 if case == "crl_revoked" else 403), response.text
    flow.signer.assert_not_called()


@pytest.mark.parametrize("prefix", ["", "sha256:"])
def test_route_refuses_successor_revoked_by_plain_or_tagged_fingerprint(flow: RenewalFixture, prefix: str) -> None:
    """Запрещает переключение на отозванный новый сертификат в обоих форматах Redis."""
    fingerprint = prefix + flow.new.fingerprint(hashes.SHA256()).hex()
    flow.db.setex(f"revoked:cert:fp:{fingerprint}", 3600, "revoked")

    response = flow.client.post(_ENDPOINT, headers=_headers(flow.old), json=flow.request)

    assert response.status_code == 401, response.text
    flow.signer.assert_called_once()


def test_route_fails_closed_if_redis_revocation_cannot_be_checked(
    flow: RenewalFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Отказывает в продлении при недоступной проверке отзыва даже для валидного JWT."""
    exists = flow.db.exists

    def failing_revocation(key: str) -> int:
        """Имитирует отказ ключей отзыва после успешной проверки blacklist JWT."""
        if key.startswith("revoked:cert:"):
            raise OSError("test revocation storage outage")
        return exists(key)

    monkeypatch.setattr(flow.db, "exists", failing_revocation)

    response = flow.client.post(_ENDPOINT, headers=_headers(flow.old), json=flow.request)

    assert response.status_code == 503, response.text
    flow.signer.assert_not_called()


def test_route_rejects_cert_for_wrong_csr_even_if_signed_by_renewal_ca(flow: RenewalFixture) -> None:
    """Сравнивает новый публичный ключ с CSR до возврата ответа из signer."""
    wrong = _leaf(flow.issuer, flow.original.public_key(), expires_in_days=89)
    flow.signer.return_value = renewal.DeviceRenewalResponse(certificate_pem=_pem(wrong),
                                                            issuer_pem=_pem(flow.issuer.cert))

    response = flow.client.post(_ENDPOINT, headers=_headers(flow.old), json=flow.request)

    assert response.status_code == 503, response.text


def test_rag_renewed_issuer_requires_exact_x_cert_to_caddy_der(flow: RenewalFixture) -> None:
    """Разрешает выделенный ЦС записи только для точного сертификата данного mTLS."""
    headers = [(name.lower().encode(), value.encode()) for name, value in _headers(flow.new).items()]
    request = Request({"type": "http", "headers": headers})
    identity = security.verify_mtls_client_certificate(request)
    same_der = _der_base64(flow.new)
    options: dict[str, Any] = {
        "request": request, "x_enclave_cert": None, "cert_identity": identity,
        "redis_client": flow.db, "action_label": "учебная запись RAG",
    }

    current, key = _authorize_rag_write_certificate(raw_cert=same_der, explicit_device_cert=same_der, **options)

    assert current == flow.new
    assert key == flow.new_key.public_key()
    another_valid_leaf = _der_base64(_leaf(flow.issuer, flow.original.public_key()))
    with pytest.raises(HTTPException) as rejected:
        _authorize_rag_write_certificate(raw_cert=another_valid_leaf,
                                         explicit_device_cert=another_valid_leaf, **options)
    assert rejected.value.status_code == 403
    with pytest.raises(HTTPException) as fallback:
        _authorize_rag_write_certificate(raw_cert=same_der, **options)
    assert fallback.value.status_code == 401


@pytest.mark.parametrize("logged_in_with_totp", [False, True])
def test_rotated_jwt_preserves_only_the_validated_authentication_method(
    flow: RenewalFixture, logged_in_with_totp: bool
) -> None:
    """Cохраняет признак TOTP штатного входа после ротации и не добавляет его старым сессиям."""
    claims = {"sub": "admin", "amr": ["pwd", "otp"]} if logged_in_with_totp else {"sub": "admin"}
    refresh = security.create_refresh_token(claims, role=security.Role.SUPERADMIN)
    access, rotated, _username, _role = security.rotate_refresh_token(refresh)

    assert security.decode_access_token(access).get("amr") == claims.get("amr")
    assert security.decode_access_token(rotated).get("amr") == claims.get("amr")


def test_route_rejects_excessive_or_malformed_http_body_without_sending_it(flow: RenewalFixture) -> None:
    """Отклоняет переполненное тело и не отражает данные некорректного JSON в ответе."""
    headers = _headers(flow.old)
    excessive = flow.client.post(_ENDPOINT, headers=headers, content=b"x" * (64 * 1024 + 1))
    malformed = flow.client.post(_ENDPOINT, headers=headers, content=json.dumps({"proof": "fixture-proof"}))

    assert excessive.status_code == 413, excessive.text
    assert malformed.status_code == 422, malformed.text
    assert "fixture-proof" not in malformed.text
    flow.signer.assert_not_called()
