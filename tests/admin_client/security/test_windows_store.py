"""Проверяет регистрацию ключа Windows и совместимость административного mTLS."""

import base64
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from src.admin.client.backend.security import mtls
from src.admin.client.backend.security.identity import EnrollmentError, WindowsIdentity, enrollment, policy
from src.admin.client.backend.security.identity import state as storage
from src.admin.client.backend.security.signing import signer as client_signer
from src.admin.client.backend.security.signing import windows_store


@pytest.fixture
def authority() -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    """Создаёт учебный корень с именем проекта и независимым ключом."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Financial AI Agent Root Authority")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _device_csr() -> x509.CertificateSigningRequest:
    """Подписывает тестовый запрос ключом, имитирующим ключ рабочего места."""
    device = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "superadmin-workstation")])
    return x509.CertificateSigningRequestBuilder().subject_name(name).sign(device, hashes.SHA256())


def _leaf(
    authority: tuple[rsa.RSAPrivateKey, x509.Certificate],
    csr: x509.CertificateSigningRequest,
    *,
    only_client_auth: bool = True,
) -> x509.Certificate:
    """Выпускает тестовый сертификат с профилем рабочего места."""
    ca_key, ca = authority
    e_ku = [ExtendedKeyUsageOID.CLIENT_AUTH]
    if not only_client_auth:
        e_ku.append(ExtendedKeyUsageOID.SERVER_AUTH)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "superadmin-workstation"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "admin_operator"),
        ]
    )
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(x509.ExtendedKeyUsage(e_ku), True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
        .sign(ca_key, hashes.SHA256())
    )


def _test_enrollment_store(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    authority: tuple[rsa.RSAPrivateKey, x509.Certificate],
) -> None:
    """Подменяет системное хранилище и изолирует состояние от профиля разработчика."""
    monkeypatch.setattr(storage, "_state_path", lambda: tmp_path / "enrollment" / "state.json")
    monkeypatch.setattr(enrollment, "_mutation_lock", nullcontext)
    ca_der = authority[1].public_bytes(serialization.Encoding.DER)
    monkeypatch.setattr(policy.ssl, "enum_certificates", lambda _: [(ca_der, "x509_asn", True)], raising=False)


def test_pending_request_reuses_windows_public_csr(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    authority: tuple[rsa.RSAPrivateKey, x509.Certificate],
) -> None:
    """Сохраняет один подписанный запрос и требует неэкспортируемый ключ Windows."""
    _test_enrollment_store(monkeypatch, tmp_path, authority)
    csr = _device_csr()
    generated = []

    def execute(tool: str, args: list[str], error_message: str) -> bytes:
        """Имитирует создание открытого файла средствами certreq."""
        assert tool == "certreq.exe" and args[:3] == ["-q", "-new", "-user"]
        policy = Path(args[-2]).read_text(encoding="ascii")
        assert 'ProviderName = "Microsoft Software Key Storage Provider"' in policy
        assert "Exportable = FALSE" in policy
        Path(args[-1]).write_bytes(csr.public_bytes(serialization.Encoding.PEM))
        generated.append(tool)
        return b""

    monkeypatch.setattr(enrollment, "_run_windows_tool", execute)
    pending = enrollment.prepare_request()
    assert pending["csr_sha256"] == sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest()
    assert enrollment.prepare_request() == pending
    assert generated == ["certreq.exe"]
    renewed = enrollment.prepare_request(replace_pending=True)
    assert renewed["request_id"] != pending["request_id"]
    assert enrollment.prepare_request() == renewed
    assert generated == ["certreq.exe", "certreq.exe"]


def test_install_rejects_wrong_key_and_profile_then_switches_identity(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    authority: tuple[rsa.RSAPrivateKey, x509.Certificate],
) -> None:
    """Сохраняет прежний выбор при ошибке и переключает его после успешной проверки ключа."""
    _test_enrollment_store(monkeypatch, tmp_path, authority)
    csr = _device_csr()
    pending = {"request_id": "current", "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode("ascii")}
    initial_state = {"active": {"thumbprint": "old"}, "pending": pending}
    storage._write_state(initial_state)
    certificate = _leaf(authority, csr)
    installed = []

    def key_operation(thumbprint: str) -> bytes:
        """Отклоняет выбор до подтверждения установки Windows."""
        assert thumbprint == certificate.fingerprint(hashes.SHA1()).hex().upper()
        if not installed:
            raise EnrollmentError("Ключ ещё не связан с открытым сертификатом.")
        return b""

    def execute(tool: str, args: list[str], error_message: str) -> bytes:
        """Проверяет передачу только открытого сертификата в certreq."""
        assert tool == "certreq.exe" and args[:3] == ["-q", "-accept", "-user"]
        assert Path(args[-1]).read_bytes() == certificate.public_bytes(serialization.Encoding.DER)
        installed.append(tool)
        return b""

    monkeypatch.setattr(enrollment, "_store_key_operation", key_operation)
    monkeypatch.setattr(enrollment, "_run_windows_tool", execute)
    wrong_key = _leaf(authority, _device_csr())
    wrong_profile = _leaf(authority, csr, only_client_auth=False)
    for rejected in (wrong_key, wrong_profile):
        with pytest.raises(EnrollmentError):
            enrollment.install_response("current", rejected.public_bytes(serialization.Encoding.PEM).decode("ascii"))
        assert storage._read_state() == initial_state

    response = enrollment.install_response("current", certificate.public_bytes(serialization.Encoding.PEM).decode())
    assert response["thumbprint"] == certificate.fingerprint(hashes.SHA1()).hex().upper()
    assert "pending" not in storage._read_state()
    assert installed == ["certreq.exe"]


def test_curl_checks_exact_ca_and_preserves_large_utf8_body(
    monkeypatch: pytest.MonkeyPatch,
    authority: tuple[rsa.RSAPrivateKey, x509.Certificate],
) -> None:
    """Передаёт большой JSON без перекодирования и хранит токен в окружении дочернего процесса."""
    key_id = "C" * 40
    ca_pem = authority[1].public_bytes(serialization.Encoding.PEM).decode("ascii")
    identity = WindowsIdentity(key_id, "", ca_pem, "")
    monkeypatch.setattr(mtls, "windows_system_binary", Path)
    monkeypatch.setenv("UNRELATED_TEST_SECRET", "TEST_SHOULD_NOT_REACH_CURL")
    json_item = '{"name":"пример","text":"строка"}'.encode("utf-8")
    body = b"[" + b",\r\n".join([json_item] * 240_000) + b"]"
    assert len(body) > 10 * 1024 * 1024
    request = requests.Request(
        "POST",
        "https://admin.example.test/api/docs",
        headers={"Authorization": "Bearer TEST_CREDENTIAL"},
        data=body,
    ).prepare()

    def run(command: list[str], **kwargs: object) -> mtls.subprocess.CompletedProcess[bytes]:
        """Проверяет контракт нативного вызова и возвращает имитированный HTTP-ответ."""
        argument = command[command.index("--cert") + 1]
        assert argument == rf"CurrentUser\MY\{key_id}"
        assert Path(command[command.index("--cacert") + 1]).read_text(encoding="ascii") == ca_pem
        assert "--tlsv1.3" in command and "--ssl-no-revoke" not in command and "--insecure" not in command
        assert all("TEST_CREDENTIAL" not in part for part in command)
        assert command[command.index("--data-binary") + 1] == "@-"
        assert kwargs["input"] == body
        environment = kwargs["env"]
        assert isinstance(environment, dict)
        assert environment["FIAA_REQUEST_HEADER_0"] == "Authorization: Bearer TEST_CREDENTIAL"
        assert not mtls.os.environ.get("FIAA_REQUEST_HEADER_0")
        assert "UNRELATED_TEST_SECRET" not in environment
        response = b'HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"ok":true}'
        return mtls.subprocess.CompletedProcess(command, 0, stdout=response)

    monkeypatch.setattr(mtls.subprocess, "CREATE_NO_WINDOW", 0, raising=False)
    monkeypatch.setattr(mtls.subprocess, "run", run)
    with mtls.WindowsMtlsSession(lambda: identity) as session:
        response = session.send(request, timeout=(3, 10))
    response.raise_for_status()
    assert response.json() == {"ok": True}


@pytest.mark.parametrize("invalid", ["Bearer START\r\nX-Other: END", "Bearer \x00token", "Bearer \x1btoken"])
def test_windows_curl_rejects_unsafe_header(invalid: str) -> None:
    """Закрывает передачу управляющих символов в заголовках перед запуском утилиты."""
    request = requests.Request("GET", "https://admin.example.test/").prepare()
    request.headers["Authorization"] = invalid
    with pytest.raises(requests.RequestException, match="заголовок"):
        mtls._request_data(request)


def test_legacy_curl_has_an_actionable_version_error(
    monkeypatch: pytest.MonkeyPatch,
    authority: tuple[rsa.RSAPrivateKey, x509.Certificate],
) -> None:
    """Показывает требуемую версию, если системный curl не поддерживает переменные."""
    ca_pem = authority[1].public_bytes(serialization.Encoding.PEM).decode("ascii")
    identity = WindowsIdentity("C" * 40, "", ca_pem, "")
    request = requests.Request("GET", "https://admin.example.test/").prepare()
    monkeypatch.setattr(mtls, "windows_system_binary", Path)
    monkeypatch.setattr(mtls.subprocess, "CREATE_NO_WINDOW", 0, raising=False)
    monkeypatch.setattr(
        mtls.subprocess,
        "run",
        lambda *args, **kwargs: mtls.subprocess.CompletedProcess(
            args[0],
            2,
            stderr=b"curl: option --variable: is unknown",
        ),
    )
    with pytest.raises(requests.ConnectionError, match=r"8\.3\.0"):
        mtls._curl_request(request, identity, 1.0)


def test_windows_signer_binds_public_certificate_to_rag_header(
    monkeypatch: pytest.MonkeyPatch,
    authority: tuple[rsa.RSAPrivateKey, x509.Certificate],
) -> None:
    """Получает подпись из Windows, предъявляет тот же сертификат без переносов строк."""
    cert = _leaf(authority, _device_csr())
    identity = WindowsIdentity(
        "A" * 40,
        cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        authority[1].public_bytes(serialization.Encoding.PEM).decode("ascii"),
        "",
    )
    monkeypatch.setattr(windows_store, "sign_with_windows_identity", lambda selected, payload: "TEST_SIGNATURE")
    signer = client_signer.ZeroTrustClientSigner(mode="windows_store", windows_identity=identity)
    headers = signer.create_rag_request_headers(b"{}", nonce="test-nonce", timestamp=100)
    assert headers["X-Signature"] == "TEST_SIGNATURE"
    assert base64.b64decode(headers["X-Cert"], validate=True) == cert.public_bytes(serialization.Encoding.DER)


@pytest.mark.parametrize(
    "url",
    [
        "http://admin.example.test/api/auth/mtls/status",
        "https://user:pass@admin.example.test/api/auth/mtls/status",
        "https://admin.example.test/api/auth/mtls/status#fragment",
        "https:///api/auth/mtls/status",
    ],
)
def test_windows_mtls_session_rejects_invalid_url_without_identity(url: str) -> None:
    """Отклоняет открытый HTTP, учётные данные и фрагмент в URL при отсутствии удостоверения Windows."""
    request = requests.PreparedRequest()
    request.method = "GET"
    request.url = url
    with mtls.WindowsMtlsSession(lambda: None) as session:
        session.cert = ("client.crt", "client.key")
        with pytest.raises(requests.exceptions.InvalidURL):
            session.send(request)


def test_windows_mtls_session_rejects_missing_cert_when_mtls_required() -> None:
    """Отклоняет запрос без удостоверения Windows и без PEM-пары mTLS."""
    request = requests.Request("GET", "https://admin.example.test/api/auth/mtls/status").prepare()
    with mtls.WindowsMtlsSession(lambda: None) as session:
        with pytest.raises(requests.exceptions.SSLError, match="Клиентский сертификат mTLS не настроен"):
            session.send(request)


def test_windows_mtls_session_rejects_disabled_tls_verify() -> None:
    """Запрещает отключение проверки сертификата сервера в PEM-режиме."""
    request = requests.Request("GET", "https://admin.example.test/api/auth/mtls/status").prepare()
    with mtls.WindowsMtlsSession(lambda: None) as session:
        session.cert = ("client.crt", "client.key")
        with pytest.raises(requests.exceptions.SSLError, match="Проверка TLS-сертификата"):
            session.send(request, verify=False)
        session.verify = False
        with pytest.raises(requests.exceptions.SSLError, match="Проверка TLS-сертификата"):
            session.send(request)


def test_windows_mtls_session_allows_https_with_pem_cert_and_verify(monkeypatch: pytest.MonkeyPatch) -> None:
    """Пропускает HTTPS-запрос с PEM-сертификатом и включённой проверкой TLS в базовый Session."""
    request = requests.Request("GET", "https://admin.example.test/api/auth/mtls/status").prepare()
    expected = requests.Response()
    expected.status_code = 200
    called: dict[str, object] = {}

    def fake_send(self: requests.Session, req: requests.PreparedRequest, **kwargs: object) -> requests.Response:
        """Фиксирует вызов родительского метода отправки requests."""
        called["url"] = req.url
        called["verify"] = self.verify
        called["cert"] = self.cert
        return expected

    monkeypatch.setattr(requests.Session, "send", fake_send)
    with mtls.WindowsMtlsSession(lambda: None) as session:
        session.verify = "ca.crt"
        session.cert = ("client.crt", "client.key")
        response = session.send(request)

    assert response is expected
    assert called == {
        "url": "https://admin.example.test/api/auth/mtls/status",
        "verify": "ca.crt",
        "cert": ("client.crt", "client.key"),
    }


@pytest.mark.parametrize("bad_verify", [False, None, "", 0])
def test_windows_mtls_session_rejects_falsy_verify(bad_verify: object) -> None:
    """Отклоняет любые ложные значения verify в kwargs и на уровне сессии."""
    request = requests.Request("GET", "https://admin.example.test/api/auth/mtls/status").prepare()
    with mtls.WindowsMtlsSession(lambda: None) as session:
        session.cert = ("client.crt", "client.key")
        with pytest.raises(requests.exceptions.SSLError, match="Проверка TLS-сертификата"):
            session.send(request, verify=bad_verify)


@pytest.mark.parametrize("bad_cert", [None, "", (), ("", "client.key"), ("client.crt", "")])
def test_windows_mtls_session_rejects_invalid_cert_override(bad_cert: object) -> None:
    """Отклоняет пустой или сброшенный cert в kwargs даже при настроенном session.cert."""
    request = requests.Request("GET", "https://admin.example.test/api/auth/mtls/status").prepare()
    with mtls.WindowsMtlsSession(lambda: None) as session:
        session.cert = ("client.crt", "client.key")
        with pytest.raises(requests.exceptions.SSLError, match="Клиентский сертификат mTLS не настроен"):
            session.send(request, cert=bad_cert)


def test_windows_mtls_session_does_not_fallback_to_pem_on_enrollment_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Преобразует EnrollmentError в SSLError и не откатывается к PEM-сессии."""
    request = requests.Request("GET", "https://admin.example.test/api/auth/mtls/status").prepare()
    called = False

    def fail_if_called(*args: object, **kwargs: object) -> requests.Response:
        nonlocal called
        called = True
        return requests.Response()

    def broken_identity() -> None:
        raise EnrollmentError("Активный сертификат Windows повреждён.")

    monkeypatch.setattr(requests.Session, "send", fail_if_called)
    with mtls.WindowsMtlsSession(broken_identity) as session:
        session.verify = "ca.crt"
        session.cert = ("client.crt", "client.key")
        with pytest.raises(requests.exceptions.SSLError, match="повреждён"):
            session.send(request)
    assert called is False
