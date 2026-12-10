"""Продлевает удостоверение рабочей станции через локальный Unix-сокет."""

import base64
from contextlib import closing
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import socketserver
import sqlite3
import stat
import sys
from tempfile import NamedTemporaryFile
from typing import Literal

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID

if __package__:
    from .core.cert_issuer import (
        ADMIN_DEVICE_VALIDITY_DAYS,
        admin_device_key_usage,
        admin_device_subject,
        sign_admin_device_certificate,
    )
    from .issue_admin_device import load_device_request, validate_device_request
else:
    from core.cert_issuer import (
        ADMIN_DEVICE_VALIDITY_DAYS,
        admin_device_key_usage,
        admin_device_subject,
        sign_admin_device_certificate,
    )
    from issue_admin_device import load_device_request, validate_device_request


CA_COMMON_NAME = "Financial AI Agent Admin Device Renewal Authority"
PROOF_CONTEXT = b"FIAA-ADMIN-DEVICE-RENEWAL-V1\n"
RENEWAL_WINDOW = timedelta(days=15)
IPC_LIMIT = 64 * 1024
IPC_TIMEOUT = 5
DATABASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS device_renewals (
    predecessor_sha256 TEXT PRIMARY KEY,
    csr_sha256 TEXT NOT NULL,
    successor_sha256 TEXT NOT NULL UNIQUE,
    successor_pem TEXT NOT NULL
)
"""
LEAF_EXTENSIONS = {
    ExtensionOID.BASIC_CONSTRAINTS,
    ExtensionOID.KEY_USAGE,
    ExtensionOID.EXTENDED_KEY_USAGE,
    ExtensionOID.SUBJECT_KEY_IDENTIFIER,
    ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
}
RenewalStatus = Literal["invalid", "outside_window", "conflict", "unavailable"]


class RenewalError(ValueError):
    """Передаёт коду административного API безопасную категорию отказа."""

    def __init__(self, status: RenewalStatus) -> None:
        """Сохраняет ограниченный код без материалов запроса."""
        super().__init__(status)
        self.status = status


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    """Заменяет файл атомарно внутри того же тома и оставляет заданный режим доступа."""
    stream = NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False)
    try:
        temporary = Path(stream.name)
        with stream:
            os.chmod(temporary, mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
        if os.name == "posix":
            directory_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


def _new_ca(now: datetime) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    """Создаёт независимый CA, предназначенный для подписи конечных ClientAuth."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert, key


def _load_or_create_ca(
    material_path: Path, public_path: Path, *, now: datetime,
) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    """Сохраняет пару CA единым файлом и восстанавливает из него публичную копию."""
    if material_path.exists():
        if os.name == "posix" and stat.S_IMODE(material_path.stat().st_mode) != 0o600:
            raise OSError("Неверные права файла CA продления")
        material = json.loads(material_path.read_bytes())
        key = serialization.load_pem_private_key(material["private_key_pem"].encode("ascii"), password=None)
        cert = x509.load_pem_x509_certificate(material["certificate_pem"].encode("ascii"))
        if not isinstance(key, rsa.RSAPrivateKey) or cert.public_key() != key.public_key():
            raise ValueError("Сертификат CA продления не соответствует ключу")
    else:
        if public_path.exists():
            raise ValueError("Публичный CA продления есть, а установленная пара отсутствует")
        cert, key = _new_ca(now)
        material = {
            "certificate_pem": cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            "private_key_pem": key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            ).decode("ascii"),
        }
        _atomic_write(material_path, json.dumps(material).encode("ascii"), 0o600)

    cert.verify_directly_issued_by(cert)
    pem = cert.public_bytes(serialization.Encoding.PEM)
    if public_path.exists() and public_path.read_bytes() != pem:
        raise ValueError("Публичный CA продления не совпадает с установленной парой")
    _atomic_write(public_path, pem, 0o644)
    return cert, key


def _validate_predecessor(cert: x509.Certificate, ca: x509.Certificate, now: datetime) -> rsa.RSAPublicKey:
    """Проверяет точный профиль Windows, действующую цепочку и окно продления."""
    pub = cert.public_key()
    if (
        cert.subject != admin_device_subject()
        or not isinstance(pub, rsa.RSAPublicKey)
        or not 2048 <= pub.key_size <= 4096
        or pub.public_numbers().e != 65537
        or cert.serial_number.bit_length() != 159
        or {extension.oid for extension in cert.extensions} != LEAF_EXTENSIONS
        or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        or cert.extensions.get_extension_for_class(x509.KeyUsage).value != admin_device_key_usage()
        or list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        != [ExtendedKeyUsageOID.CLIENT_AUTH]
        or cert.not_valid_after_utc - cert.not_valid_before_utc > timedelta(days=ADMIN_DEVICE_VALIDITY_DAYS, minutes=5)
        or not cert.not_valid_before_utc <= now < cert.not_valid_after_utc
        or not ca.not_valid_before_utc <= now < ca.not_valid_after_utc
    ):
        raise RenewalError("invalid")
    cert.verify_directly_issued_by(ca)
    if cert.not_valid_after_utc - now > RENEWAL_WINDOW:
        raise RenewalError("outside_window")
    return pub


def _project_ca(path: Path) -> x509.Certificate:
    """Загружает самоподписанный CA платформы из публичного тома."""
    certificate = x509.load_pem_x509_certificate(path.read_bytes())
    certificate.verify_directly_issued_by(certificate)
    if not certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("Проектный сертификат не является CA")
    return certificate


class RenewalIssuer:
    """Выдаёт одному действующему сертификату одного подписанного преемника."""

    def __init__(self, private_dir: Path, public_ca_path: Path, project_ca_path: Path) -> None:
        """Загружает изолированную пару CA и создаёт SQLite реестр продлений."""
        _project_ca(project_ca_path)
        self._key_ca, self._key = _load_or_create_ca(
            private_dir / "ca_state.json", public_ca_path, now=datetime.now(UTC)
        )
        self._public_pem = self._key_ca.public_bytes(serialization.Encoding.PEM).decode("ascii")
        self._project_ca_path = project_ca_path
        self._database = private_dir / "renewals.sqlite3"
        with closing(sqlite3.connect(self._database)) as records, records:
            records.execute(DATABASE_SCHEMA)

    def renew(
        self, certificate_der: bytes, csr_pem: bytes, proof: bytes, *, now: datetime | None = None,
    ) -> dict[str, str]:
        """Привязывает новый CSR к проживающему в хранилище Windows действующему ключу."""
        moment = datetime.now(UTC) if now is None else now
        cert = x509.load_der_x509_certificate(certificate_der)
        is_successor = cert.issuer == self._key_ca.subject
        issuer = self._key_ca if is_successor else _project_ca(self._project_ca_path)
        old_key = _validate_predecessor(cert, issuer, moment)

        request = load_device_request(csr_pem)
        new_key = validate_device_request(request)
        if new_key == old_key:
            raise RenewalError("invalid")
        predecessor_sha = cert.fingerprint(hashes.SHA256()).hex()
        csr_sha = sha256(request.public_bytes(serialization.Encoding.DER)).hexdigest()
        old_key.verify(
            proof,
            PROOF_CONTEXT + predecessor_sha.encode("ascii") + b"\n" + csr_sha.encode("ascii"),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH),
            hashes.SHA256(),
        )
        with closing(sqlite3.connect(self._database, timeout=IPC_TIMEOUT)) as records, records:
            records.execute("BEGIN IMMEDIATE")
            if is_successor and records.execute(
                "SELECT 1 FROM device_renewals WHERE successor_sha256 = ?", (predecessor_sha,)
            ).fetchone() is None:
                raise RenewalError("invalid")
            issued = records.execute(
                "SELECT csr_sha256, successor_pem FROM device_renewals WHERE predecessor_sha256 = ?", (predecessor_sha,)
            ).fetchone()
            if issued is not None:
                if issued[0] != csr_sha:
                    raise RenewalError("conflict")
                pem = issued[1]
            else:
                if self._key_ca.not_valid_after_utc <= moment + RENEWAL_WINDOW:
                    raise RenewalError("unavailable")
                serial = x509.random_serial_number() | (1 << 158)
                successor = sign_admin_device_certificate(new_key, serial, moment, self._key_ca, self._key)
                pem = successor.public_bytes(serialization.Encoding.PEM).decode("ascii")
                records.execute(
                    "INSERT INTO device_renewals VALUES (?, ?, ?, ?)",
                    (predecessor_sha, csr_sha, successor.fingerprint(hashes.SHA256()).hex(), pem),
                )
        return {"certificate_pem": pem, "issuer_pem": self._public_pem}


class _RequestHandler(socketserver.StreamRequestHandler):
    """Обрабатывает не более одной строки NDJSON и ограничивает таймаут IPC."""

    timeout = IPC_TIMEOUT

    def handle(self) -> None:
        """Передаёт запрос подписанту без протоколирования данных."""
        try:
            message = self.rfile.readline(IPC_LIMIT + 1)
            if not message:
                return
            if len(message) > IPC_LIMIT or not message.endswith(b"\n"):
                raise RenewalError("invalid")
            body = json.loads(message)
            if not isinstance(body, dict) or set(body) != {"certificate_der", "csr_pem", "proof"}:
                raise RenewalError("invalid")
            if any(not isinstance(value, str) for value in body.values()):
                raise RenewalError("invalid")
            server: _RenewalSocket = self.server
            result = server.issuer.renew(
                base64.b64decode(body["certificate_der"], validate=True), body["csr_pem"].encode("ascii"),
                base64.b64decode(body["proof"], validate=True),
            )
        except RenewalError as exc:
            result = {"error": exc.status}
        except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError,
                x509.ExtensionNotFound, x509.DuplicateExtension):
            result = {"error": "invalid"}
        except (OSError, sqlite3.Error):
            result = {"error": "unavailable"}
        try:
            self.wfile.write(json.dumps(result).encode("utf-8") + b"\n")
        except OSError:
            return


class _RenewalSocket(socketserver.TCPServer):
    """Слушает исключительно файловый сокет, доступный административному API."""

    def __init__(self, address: Path, issuer: RenewalIssuer) -> None:
        """Назначает подписанта и запускает приём запросов по локальному адресу."""
        self.issuer = issuer
        self.address_family = socket.AF_UNIX
        super().__init__(str(address), _RequestHandler)


def main() -> int:
    """Блокирует повторный daemon и публикует Unix-сокет после готовности подписанта."""
    if sys.platform != "linux":
        return 1
    import fcntl

    os.umask(0o077)
    socket_path = Path("/run/admin-device-renewal/issuer.sock")
    private_path = Path("/var/lib/admin-device-renewal")
    public_path = Path("/run/admin-device-renewal-ca/ca.crt")
    try:
        with (private_path / "issuer.lock").open("a+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            issuer = RenewalIssuer(private_path, public_path, Path("/project-ca/ca.crt"))
            if socket_path.exists():
                if not stat.S_ISSOCK(socket_path.lstat().st_mode):
                    raise OSError("Путь издателя занят")
                socket_path.unlink()
            with _RenewalSocket(socket_path, issuer) as server:
                socket_path.chmod(0o660)
                server.serve_forever()
    except (OSError, ValueError, sqlite3.Error, InvalidSignature, UnsupportedAlgorithm, KeyError, TypeError,
            x509.ExtensionNotFound, x509.DuplicateExtension):
        print("Не удалось запустить издателя сертификатов продления", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
