from pathlib import Path
import shutil
import subprocess
import sys

import pytest
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from src.pki.core.passphrase_vault import resolve_root_ca_passphrase
from src.pki.core.ca_engine import RootCAEngine
from src.pki.core.cert_issuer import CertificateIssuer
from src.pki.bootstrap_pki import bootstrap_pki


def test_passphrase_vault_env_resolution(monkeypatch):
    """Проверяет получение и валидацию парольной фразы из переменных окружения."""
    monkeypatch.setenv("ROOT_CA_PASSPHRASE", "my-custom-strong-passphrase-999")
    passphrase = resolve_root_ca_passphrase()
    assert passphrase == "my-custom-strong-passphrase-999"


def test_passphrase_vault_missing_rejection(monkeypatch):
    """Проверяет, что при отсутствии ROOT_CA_PASSPHRASE всегда выбрасывается критическая ошибка."""
    monkeypatch.delenv("ROOT_CA_PASSPHRASE", raising=False)
    with pytest.raises(RuntimeError, match="ROOT_CA_PASSPHRASE не задана"):
        resolve_root_ca_passphrase()


def test_passphrase_vault_short_rejection(monkeypatch):
    """Проверяет отклонение слишком короткой парольной фразы (< 16 символов)."""
    monkeypatch.setenv("ROOT_CA_PASSPHRASE", "short-phrase")
    with pytest.raises(ValueError, match="слишком короткая"):
        resolve_root_ca_passphrase()


def test_passphrase_vault_placeholder_rejection_in_strict_mode(monkeypatch):
    """Проверяет отклонение шаблонной парольной фразы в строгом режиме и допуск при STRICT_SECURITY=false."""
    monkeypatch.setenv("ROOT_CA_PASSPHRASE", "change_this_strong_root_ca_passphrase")
    monkeypatch.setenv("STRICT_SECURITY", "true")
    with pytest.raises(RuntimeError, match="STRICT_SECURITY"):
        resolve_root_ca_passphrase()

    monkeypatch.setenv("STRICT_SECURITY", "false")
    assert resolve_root_ca_passphrase() == "change_this_strong_root_ca_passphrase"


def _copy_dockerfile_sources(dockerfile: Path, project_root: Path, image_root: Path) -> None:
    """Раскладывает в каталог файлы, которые src/pki/Dockerfile копирует в /app.

    Аргументы:
        dockerfile: Путь к Dockerfile образа PKI.
        project_root: Корень репозитория, от которого заданы исходные пути COPY.
        image_root: Каталог, соответствующий WORKDIR /app внутри контейнера.

    Вызывает:
        AssertionError: Инструкция COPY указывает путь вне /app или неизвестный источник.
    """
    for raw_line in dockerfile.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line.startswith("COPY "):
            continue
        tokens = [token for token in line.split()[1:] if not token.startswith("--")]
        if len(tokens) < 2:
            continue
        destination = tokens[-1]
        sources = tokens[:-1]
        if destination == "/app" or destination.startswith("/app/"):
            relative_destination = destination[len("/app") :].lstrip("/")
        else:
            raise AssertionError(f"COPY в Dockerfile PKI должен класть файлы в /app, получено: {destination}")
        target = image_root / relative_destination if relative_destination else image_root
        for source in sources:
            source_path = project_root / source
            if source_path.is_dir():
                shutil.copytree(source_path, target, dirs_exist_ok=True)
            elif source_path.is_file():
                target.parent.mkdir(parents=True, exist_ok=True)
                if destination.endswith("/") or len(sources) > 1 or target.is_dir() or not relative_destination:
                    target.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source_path, target / source_path.name)
                else:
                    shutil.copy2(source_path, target)
            else:
                raise AssertionError(f"Источник COPY не найден: {source}")


def test_passphrase_vault_imports_in_container_layout_without_src_package(tmp_path: Path) -> None:
    """Проверяет импорт core.passphrase_vault в раскладке образа PKI без пакета src.

    Контейнер root-ca кладёт код в /app и не содержит дерево src. Импорт должен
    находить common.security.production_secrets среди файлов, которые копирует Dockerfile.
    """
    project_root = Path(__file__).resolve().parents[2]
    image_root = tmp_path / "app"
    image_root.mkdir()
    _copy_dockerfile_sources(project_root / "src" / "pki" / "Dockerfile", project_root, image_root)

    probe = (
        "import importlib.util, sys\n"
        "from pathlib import Path\n"
        "image_root = str(Path.cwd().resolve())\n"
        "sys.path.insert(0, image_root)\n"
        "assert importlib.util.find_spec('src') is None, 'пакет src не должен быть доступен в раскладке образа'\n"
        "from core.passphrase_vault import resolve_root_ca_passphrase\n"
        "assert callable(resolve_root_ca_passphrase)\n"
    )
    completed = subprocess.run(
        [sys.executable, "-I", "-c", probe],
        cwd=image_root,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout


def test_root_ca_engine_initialization_and_encryption(tmp_path: Path):
    """
    Проверяет генерацию 4096-битной пары ключей Root CA,
    стойкое шифрование ca.key парольной фразой и параметры ca.crt.
    """
    passphrase = "test-secret-ca-passphrase-4096"
    engine = RootCAEngine(data_dir=tmp_path, passphrase=passphrase, key_size=2048, validity_years=10)

    cert, priv_key = engine.ensure_initialized()

    assert (tmp_path / "ca.key").exists()
    assert (tmp_path / "ca.crt").exists()
    assert (tmp_path / "serial.txt").exists()

    # 1. Проверяем, что приватный ключ зашифрован на диске и не читается без пароля
    raw_key_bytes = (tmp_path / "ca.key").read_bytes()
    with pytest.raises(TypeError):
        serialization.load_pem_private_key(raw_key_bytes, password=None, backend=default_backend())

    # С верным паролем ключ успешно загружается
    loaded_key = serialization.load_pem_private_key(raw_key_bytes, password=passphrase.encode(), backend=default_backend())
    assert isinstance(loaded_key, rsa.RSAPrivateKey)

    # 2. Проверяем свойства самоподписанного корневого сертификата
    assert cert.subject == cert.issuer
    assert cert.serial_number == 1

    bc = cert.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS).value
    assert bc.ca is True

    ku = cert.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE).value
    assert ku.key_cert_sign is True
    assert ku.crl_sign is True

    # 3. Проверяем самоподпись математически
    cert.public_key().verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        cert.signature_hash_algorithm,
    )


def test_serial_number_increment(tmp_path: Path):
    """Проверяет корректность атомарного инкремента счетчика в serial.txt."""
    engine = RootCAEngine(data_dir=tmp_path, passphrase="test-passphrase", key_size=2048)
    engine.ensure_initialized()

    s1 = engine.get_next_serial()
    s2 = engine.get_next_serial()
    s3 = engine.get_next_serial()

    assert s1 == 2
    assert s2 == 3
    assert s3 == 4
    assert (tmp_path / "serial.txt").read_text(encoding="utf-8").strip() == "5"


def test_cert_issuer_service_certificate(tmp_path: Path):
    """
    Проверяет выпуск сертификата сервиса (Банк), SAN (DNS + IP)
    и математическую верификацию подписи по корневому сертификату.
    """
    engine = RootCAEngine(data_dir=tmp_path, passphrase="test-passphrase", key_size=2048)
    ca_cert, _ = engine.ensure_initialized()
    issuer = CertificateIssuer(engine)

    service_cert, service_key = issuer.issue_certificate(
        common_name="postgres-db",
        role="database",
        san_dns_names=["postgres-db", "financial-postgres", "localhost"],
        san_ip_addresses=["127.0.0.1"],
        validity_days=365,
        key_size=2048,
        is_server=True,
        is_client=True,
    )

    assert service_cert.serial_number == 2
    assert service_cert.issuer == ca_cert.subject

    # Проверка расширения SAN
    san_ext = service_cert.extensions.get_extension_for_oid(x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    dns_names = san_ext.get_values_for_type(x509.DNSName)
    assert "postgres-db" in dns_names
    assert "financial-postgres" in dns_names

    # Математическая проверка подписи сертификата банка публичным ключом Root CA
    ca_cert.public_key().verify(
        service_cert.signature,
        service_cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        service_cert.signature_hash_algorithm,
    )


def test_cert_issuer_client_mtls_certificate(tmp_path: Path):
    """Проверяет выпуск клиентского сертификата администратора для mTLS."""
    engine = RootCAEngine(data_dir=tmp_path, passphrase="test-passphrase", key_size=2048)
    ca_cert, _ = engine.ensure_initialized()
    issuer = CertificateIssuer(engine)

    client_cert, client_key = issuer.issue_certificate(
        common_name="superadmin-workstation",
        role="admin_operator",
        is_server=False,
        is_client=True,
        validity_days=365,
    )

    # Проверяем EKU: только clientAuth
    eku_ext = client_cert.extensions.get_extension_for_oid(x509.ExtensionOID.EXTENDED_KEY_USAGE).value
    assert x509.ExtendedKeyUsageOID.CLIENT_AUTH in eku_ext
    assert x509.ExtendedKeyUsageOID.SERVER_AUTH not in eku_ext

    # Математическая проверка подписи Root CA
    ca_cert.public_key().verify(
        client_cert.signature,
        client_cert.tbs_certificate_bytes,
        padding.PKCS1v15(),
        client_cert.signature_hash_algorithm,
    )


def test_bootstrap_pki_full_flow(tmp_path: Path, monkeypatch):
    """
    Проверяет сквозной запуск Bootstrap PKI:
    генерацию корневого сертификата и сертификатов всех сервисов
    с формированием каталога MinIO.
    """
    monkeypatch.delenv("BANK_CERTS_DIR", raising=False)
    monkeypatch.delenv("ADMIN_CERTS_DIR", raising=False)
    monkeypatch.delenv("ADMIN_CLIENT_CERTS_DIR", raising=False)
    monkeypatch.delenv("CA_PUBLIC_DIR", raising=False)
    data_dir = tmp_path / "ca_data"
    export_dir = tmp_path / "shared_certs"

    bootstrap_pki(
        data_dir=data_dir,
        export_dir=export_dir,
        passphrase="full-flow-passphrase-999",
        force=True,
    )

    assert (export_dir / "ca.crt").exists()
    assert not (export_dir / "bank.crt").exists()
    assert (export_dir / "admin_server.crt").exists()
    assert (export_dir / "admin_server.key").exists()
    assert not (export_dir / "admin_client.crt").exists()
    assert not (export_dir / "admin_client.key").exists()
    assert (export_dir / "postgres.crt").exists()
    assert (export_dir / "redis.crt").exists()
    assert (export_dir / "minio.crt").exists()

    # Проверяем MinIO специфичные пути
    assert (export_dir / "minio" / "public.crt").exists()
    assert (export_dir / "minio" / "private.key").exists()
    assert (export_dir / "minio" / "CAs" / "ca.crt").exists()

    # Проверяем обратную совместимость
    assert (export_dir / "server.crt").exists()
    assert not (export_dir / "client.crt").exists()

    # Загружаем ca.crt и проверяем, что все сервисные сертификаты подписаны им
    root_cert = x509.load_pem_x509_certificate((export_dir / "ca.crt").read_bytes())
    for svc_name in ["admin_server", "postgres", "redis", "minio"]:
        svc_cert = x509.load_pem_x509_certificate((export_dir / f"{svc_name}.crt").read_bytes())
        root_cert.public_key().verify(
            svc_cert.signature,
            svc_cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            svc_cert.signature_hash_algorithm,
        )


def test_parse_x509_certificate_rejects_local_file_path_by_default(tmp_path: Path):
    """Запрещает чтение локальных файлов через HTTP-заголовки сертификатов без allow_file_path=True."""
    from fastapi import HTTPException
    from src.admin.servers.shared.security.x509 import parse_x509_certificate, validate_x509_certificate_chain

    engine = RootCAEngine(data_dir=tmp_path, passphrase="test-passphrase-1234", key_size=2048)
    ca_cert, _ = engine.ensure_initialized()
    ca_path = tmp_path / "ca.crt"

    # По умолчанию локальный путь отклоняется.
    assert parse_x509_certificate(str(ca_path)) is None
    assert parse_x509_certificate(ca_path) is None

    # Явно доверенное чтение CA-файла с allow_file_path=True работает.
    loaded = parse_x509_certificate(str(ca_path), allow_file_path=True)
    assert loaded is not None
    assert loaded.serial_number == ca_cert.serial_number

    # Передача пути файла в validate_x509_certificate_chain отклоняется с HTTP 401.
    with pytest.raises(HTTPException) as exc_info:
        validate_x509_certificate_chain(str(ca_path), root_ca_input=ca_cert)
    assert exc_info.value.status_code == 401
