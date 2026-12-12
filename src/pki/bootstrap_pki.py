#!/usr/bin/env python3
"""
Скрипт начальной инициализации и автоматического выпуска инфраструктурных сертификатов (Bootstrap PKI).
Может запускаться как автономная утилита на хосте, так и внутри контейнера Root CA.
"""

import datetime
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from src.pki.core.ca_engine import RootCAEngine
    from src.pki.core.cert_issuer import CertificateIssuer
    from src.pki.core.passphrase_vault import resolve_root_ca_passphrase
except ImportError:
    try:
        from .core.ca_engine import RootCAEngine
        from .core.cert_issuer import CertificateIssuer
        from .core.passphrase_vault import resolve_root_ca_passphrase
    except ImportError:
        from core.ca_engine import RootCAEngine
        from core.cert_issuer import CertificateIssuer
        from core.passphrase_vault import resolve_root_ca_passphrase


try:
    from src.common.domain_validation import (
        DEFAULT_ADMIN_DOMAIN as PUBLIC_ADMIN_DNS_NAME,
        DEFAULT_ADMIN_LOCAL_DOMAIN as LOCAL_ADMIN_DNS_NAME,
        MAX_CN_LENGTH,
        MAX_DNS_LENGTH,
        resolve_admin_domain,
        validate_dns_domain as validate_dns_domain,
    )
except ImportError:
    from common.domain_validation import (
        DEFAULT_ADMIN_DOMAIN as PUBLIC_ADMIN_DNS_NAME,
        DEFAULT_ADMIN_LOCAL_DOMAIN as LOCAL_ADMIN_DNS_NAME,
        MAX_CN_LENGTH,
        MAX_DNS_LENGTH,
        resolve_admin_domain,
        validate_dns_domain as validate_dns_domain,
    )


_REUSE_MIN_REMAINING = datetime.timedelta(days=30)


def _dedupe(items: list[str]) -> list[str]:
    """Удаляет повторяющиеся DNS-имена с сохранением исходного порядка."""
    return list(dict.fromkeys(items))


def get_cert_fingerprint(cert: x509.Certificate) -> str:
    """Возвращает форматированный SHA-256 отпечаток сертификата."""
    raw_digest = cert.fingerprint(hashes.SHA256())
    return ":".join(f"{b:02X}" for b in raw_digest)


def certificate_remains_usable(
    certificate: x509.Certificate,
    required_dns_names: list[str] | None,
    now: datetime.datetime,
    *,
    minimum_remaining: datetime.timedelta = _REUSE_MIN_REMAINING,
    exact_dns_names: bool = False,
) -> bool:
    """Сообщает, можно ли оставить уже выпущенный сертификат без перевыпуска.

    Аргументы:
        certificate: Сертификат, прочитанный с диска.
        required_dns_names: Имена DNS, которые обязаны присутствовать в SAN.
            Пустой список не требует расширения SAN.
        now: Текущий момент в UTC.
        minimum_remaining: Минимальный остаточный срок действия сертификата.
        exact_dns_names: Требует точного совпадения набора имён DNS в SAN.

    Возвращает:
        True, если остаточный срок превышает порог и SAN покрывает требуемые имена.
    """
    if certificate.not_valid_before_utc > now or certificate.not_valid_after_utc <= now + minimum_remaining:
        return False
    if not required_dns_names:
        return True
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    present = set(san.get_values_for_type(x509.DNSName))
    required = set(required_dns_names)
    return present == required if exact_dns_names else required <= present


def restrict_private_key_permissions(root: Path) -> None:
    """Выставляет режим 0600 каждому закрытому ключу в каталоге.

    Аргументы:
        root: Корень тома, в котором лежат файлы ``*.key``, включая ``private.key`` MinIO.

    Побочные эффекты:
        Меняет права существующих файлов ключей. Отсутствующий каталог не создаёт
        и не считает ошибкой, потому что том может появиться только после bootstrap.
    """
    if not root.exists():
        return
    for key_path in root.rglob("*"):
        if key_path.is_file() and key_path.name.endswith(".key"):
            os.chmod(key_path, 0o600)


def _certificate_subject_matches(
    certificate: x509.Certificate,
    common_name: str,
    role: str,
) -> bool:
    """Проверяет совпадение CN и OU сертификата с целевой спецификацией."""
    cn_attrs = certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    ou_attrs = certificate.subject.get_attributes_for_oid(x509.NameOID.ORGANIZATIONAL_UNIT_NAME)
    present_cns = {str(attr.value) for attr in cn_attrs}
    present_ous = {str(attr.value) for attr in ou_attrs}
    return common_name in present_cns and role in present_ous


# uid:gid процессов, которые читают ключ со своего тома.
# Совпадают с useradd в образах сервисов и с пользователями официальных образов.
KEY_OWNER_BY_DIRECTORY = {
    "BANK_CERTS_DIR": (10001, 10001),
    "ADMIN_CERTS_DIR": (10001, 10001),
    "AGENT_RUNTIME_CERTS_DIR": (10001, 10001),
    "EDGE_CERTS_DIR": (0, 0),
    "CADDY_INTERNAL_CERTS_DIR": (0, 0),
    "REDIS_CERTS_DIR": (999, 1000),
    "POSTGRES_CERTS_DIR": (70, 70),
    "MINIO_CERTS_DIR": (1000, 1000),
}


def assign_private_key_owner(root: Path, uid: int, gid: int) -> None:
    """Отдаёт закрытые ключи пользователю сервиса, который их читает.

    Режим файла остаётся 0600. Чужой uid в контейнере тогда не открывает ключ,
    а процесс сервиса открывает. Без прав root смена владельца пропускается.

    Аргументы:
        root: Каталог тома с ключами.
        uid: Идентификатор пользователя сервиса.
        gid: Идентификатор группы сервиса.

    Побочные эффекты:
        Меняет владельца существующих файлов ``*.key``.
    """
    if not root.exists():
        return
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    for key_path in root.rglob("*"):
        if key_path.is_file() and key_path.name.endswith(".key"):
            os.chown(key_path, uid, gid)


# Соответствие имени сервиса его изолированному каталогу и путям в целевом томе.
_SPEC_ISOLATED_TARGETS: dict[str, tuple[str, str, str, str | None]] = {
    "enclave-ca": ("ENCLAVE_CERTS_DIR", "enclave_certs", "enclave_ca.crt", None),
    "bank": ("BANK_CERTS_DIR", "bank_certs", "bank.crt", "bank.key"),
    "admin-server": ("ADMIN_CERTS_DIR", "admin_certs", "admin_server.crt", "admin_server.key"),
    "caddy": ("EDGE_CERTS_DIR", "edge_certs", "caddy.crt", "caddy.key"),
    "admin-client": ("ADMIN_CLIENT_CERTS_DIR", "admin_client_certs", "admin_client.crt", "admin_client.key"),
    "postgres": ("POSTGRES_CERTS_DIR", "postgres_certs", "postgres.crt", "postgres.key"),
    "redis": ("REDIS_CERTS_DIR", "redis_certs", "redis.crt", "redis.key"),
    "minio": ("MINIO_CERTS_DIR", "minio_certs", "minio/public.crt", "minio/private.key"),
    "caddy-internal": (
        "CADDY_INTERNAL_CERTS_DIR",
        "caddy_internal_certs",
        "caddy_internal.crt",
        "caddy_internal.key",
    ),
    "runtime-sim": ("AGENT_RUNTIME_CERTS_DIR", "agent_runtime_certs", "runtime_sim.crt", "runtime_sim.key"),
    "rag-runtime": ("AGENT_RUNTIME_CERTS_DIR", "agent_runtime_certs", "rag_runtime.crt", "rag_runtime.key"),
}


def _copy_file_if_different(src: Path, dst: Path) -> None:
    """Копирует файл, если источник и назначение различаются по пути и байтам.

    Аргументы:
        src: Исходный файл.
        dst: Целевой путь файла.

    Побочные эффекты:
        Создаёт родительские каталоги и обновляет целевой файл при отсутствии или отличии байтов.
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        try:
            if src.resolve() == dst.resolve() or os.path.samefile(src, dst):
                return
        except OSError:
            pass
        try:
            if dst.is_file() and src.read_bytes() == dst.read_bytes():
                return
        except OSError:
            pass
    shutil.copyfile(src, dst)


def _parse_revoke_serials_env() -> set[int]:
    """Разбирает серийные номера для отзыва из переменной окружения ``REVOKE_SERIALS``."""
    serials: set[int] = set()
    for serial_text in os.getenv("REVOKE_SERIALS", "").split(","):
        cleaned = serial_text.strip()
        if cleaned:
            serials.add(int(cleaned, 0))
    return serials


def _collect_revoked_serials(
    ca_engine: RootCAEngine,
    root_cert: x509.Certificate,
    export_path: Path,
    env_revoke_serials: set[int],
) -> set[int]:
    """Собирает серийные номера, отозванные в реестре ЦС, CRL или через ``REVOKE_SERIALS``."""
    revoked = {serial for serial, _ in ca_engine.load_revoked_serials()} | env_revoke_serials
    ca_public_dir = os.getenv("CA_PUBLIC_DIR", "").strip()
    crl_candidates = [export_path / "ca.crl", export_path / "ca_public" / "ca.crl"]
    if ca_public_dir:
        crl_candidates.append(Path(ca_public_dir).resolve() / "ca.crl")
    for crl_path in crl_candidates:
        if not crl_path.is_file():
            continue
        try:
            crl = x509.load_pem_x509_crl(crl_path.read_bytes())
            if crl.is_signature_valid(root_cert.public_key()):
                revoked.update(entry.serial_number for entry in crl)
        except (ValueError, OSError):
            continue
    return revoked


def _candidate_cert_paths(spec: dict[str, Any], export_path: Path) -> list[Path]:
    """Возвращает возможные пути уже выпущенного сертификата в порядке приоритета."""
    candidates = [export_path / spec["cert_filename"]]
    target = _SPEC_ISOLATED_TARGETS.get(spec["name"])
    if target is not None:
        env_var, export_subdir, cert_rel, _key_rel = target
        if spec["name"] == "minio":
            candidates.append(export_path / "minio" / "public.crt")
        candidates.append(export_path / export_subdir / cert_rel)
        env_dir = os.getenv(env_var, "").strip()
        if env_dir:
            candidates.append(Path(env_dir).resolve() / cert_rel)
    return candidates


def _candidate_key_paths(spec: dict[str, Any], export_path: Path) -> list[Path]:
    """Возвращает допустимые пути закрытого ключа для проверки повторного использования."""
    candidates = [export_path / spec["key_filename"]]
    target = _SPEC_ISOLATED_TARGETS.get(spec["name"])
    if target is not None:
        env_var, export_subdir, _cert_rel, key_rel = target
        env_dir = os.getenv(env_var, "").strip()
        if key_rel is not None:
            if env_dir:
                candidates.append(Path(env_dir).resolve() / key_rel)
            if spec["name"] == "admin-client":
                candidates.append(export_path / export_subdir / key_rel)
    return candidates


def _public_keys_match(cert: x509.Certificate, private_key_path: Path) -> bool:
    """Проверяет, что закрытый ключ соответствует открытому ключу сертификата."""
    try:
        loaded_key = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    except (ValueError, TypeError, OSError):
        return False
    cert_pub = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_pub = loaded_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return cert_pub == key_pub


def _has_matching_enclave_public_key(cert: x509.Certificate, export_path: Path) -> bool:
    """Проверяет наличие ``enclave_public.pem``, совпадающего с ключом сертификата анклава."""
    expected_pub = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    candidates = [
        export_path / "enclave_certs" / "enclave_public.pem",
        export_path / "enclave_public.pem",
    ]
    enclave_dir = os.getenv("ENCLAVE_CERTS_DIR", "").strip()
    if enclave_dir:
        candidates.append(Path(enclave_dir).resolve() / "enclave_public.pem")
    for pub_path in candidates:
        if not pub_path.is_file():
            continue
        try:
            loaded_pub = serialization.load_pem_public_key(pub_path.read_bytes())
            loaded_der = loaded_pub.public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            if loaded_der == expected_pub:
                return True
        except (ValueError, TypeError, OSError):
            continue
    return False


def _find_reusable_material(
    spec: dict[str, Any],
    root_cert: x509.Certificate,
    export_path: Path,
    revoked_serials: set[int],
    now: datetime.datetime,
) -> tuple[x509.Certificate, Path, Path | None] | None:
    """Ищет действующий сертификат и парный ключевой материал, пригодные без перевыпуска."""
    for cert_candidate in _candidate_cert_paths(spec, export_path):
        if not cert_candidate.is_file():
            continue
        try:
            existing_cert = x509.load_pem_x509_certificate(cert_candidate.read_bytes())
        except (ValueError, OSError):
            continue
        if existing_cert.serial_number in revoked_serials:
            continue
        try:
            existing_cert.verify_directly_issued_by(root_cert)
        except Exception:
            continue
        if not (
            certificate_remains_usable(
                existing_cert, spec.get("san_dns"), now,
                minimum_remaining=spec.get("minimum_remaining", _REUSE_MIN_REMAINING),
                exact_dns_names=spec.get("exact_dns_names", False),
            )
            and _certificate_subject_matches(existing_cert, spec["cn"], spec["role"])
        ):
            continue
        if spec["name"] == "enclave-ca":
            if _has_matching_enclave_public_key(existing_cert, export_path):
                return existing_cert, cert_candidate, None
            continue
        for key_candidate in _candidate_key_paths(spec, export_path):
            if key_candidate.is_file() and _public_keys_match(existing_cert, key_candidate):
                return existing_cert, cert_candidate, key_candidate
    return None


def _previous_issued_serial(
    spec: dict[str, Any],
    root_cert: x509.Certificate,
    export_path: Path,
) -> int | None:
    """Возвращает серийный номер заменяемого сертификата, подписанного текущим Root CA."""
    for cert_candidate in _candidate_cert_paths(spec, export_path):
        if not cert_candidate.is_file():
            continue
        try:
            previous_cert = x509.load_pem_x509_certificate(cert_candidate.read_bytes())
            previous_cert.verify_directly_issued_by(root_cert)
            return previous_cert.serial_number
        except Exception:
            continue
    return None


def bootstrap_pki(
    data_dir: Path | str,
    export_dir: Path | str,
    passphrase: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Выполняет полный цикл инициализации Root CA и выпуска сертификатов сервисов.

    Повторный запуск оставляет сертификат, если до истечения больше 30 суток
    и SAN соответствует спецификации. Для сертификатов Caddy и admin-server
    набор DNS-имён должен точно совпадать, чтобы исключить прежние домены.
    Действующий клиентский PEM-комплект сохраняется до истечения срока действия.

    Аргументы:
        data_dir: Каталог закрытых данных Root CA.
        export_dir: Каталог, куда экспортируются сертификаты сервисов.
        passphrase: Парольная фраза ключа Root CA. Пустое значение берётся из окружения.
        force: Перевыпускает Root CA и сервисные сертификаты, сбрасывая прежний реестр отзыва.

    Возвращает:
        Манифест с серийными номерами и статусом VALID или ISSUED.

    Вызывает:
        ValueError: Значение ``ADMIN_DOMAIN`` или ``ADMIN_LOCAL_DOMAIN`` не проходит валидацию DNS.

    Побочные эффекты:
        Создаёт каталоги, записывает сертификаты и выставляет режим 0600
        каждому закрытому ключу в каталоге экспорта и выделенных томах.
    """
    public_admin_domain = resolve_admin_domain(
        "ADMIN_DOMAIN",
        PUBLIC_ADMIN_DNS_NAME,
        max_length=MAX_CN_LENGTH,
    )
    local_admin_domain = resolve_admin_domain(
        "ADMIN_LOCAL_DOMAIN",
        LOCAL_ADMIN_DNS_NAME,
        max_length=MAX_DNS_LENGTH,
    )

    data_path = Path(data_dir).resolve()
    export_path = Path(export_dir).resolve()

    data_path.mkdir(parents=True, exist_ok=True)
    export_path.mkdir(parents=True, exist_ok=True)

    actual_passphrase = passphrase or resolve_root_ca_passphrase()

    print("=================================================================")
    print("      ZERO-TRUST PKI BOOTSTRAP ENGINE: ИНИЦИАЛИЗАЦИЯ             ")
    print("=================================================================")
    print(f"[*] Директория изолированных данных CA: {data_path}")
    print(f"[*] Директория экспорта сертификатов:   {export_path}")

    # 1. Инициализация или загрузка Root CA
    ca_engine = RootCAEngine(
        data_dir=data_path,
        passphrase=actual_passphrase,
        key_size=4096,
        validity_years=10,
    )

    if force and ca_engine.key_path.exists():
        print("[!] Принудительная перегенерация Root CA (force=True)...")
        root_cert, _ = ca_engine.initialize(force=True)
    else:
        root_cert, _ = ca_engine.ensure_initialized()

    # Экспорт корневого публичного сертификата
    ca_export_target = export_path / "ca.crt"
    ca_engine.export_ca_certificate(ca_export_target)
    print(f"[+] Корневой сертификат ca.crt успешно экспортирован -> {ca_export_target}")
    print(f"    - Serial:       {root_cert.serial_number}")
    print(f"    - Fingerprint:  {get_cert_fingerprint(root_cert)}")
    print(f"    - Valid Until:  {root_cert.not_valid_after_utc.isoformat()}")

    issuer = CertificateIssuer(ca_engine)

    manifest = {
        "root_ca": {
            "serial": root_cert.serial_number,
            "fingerprint": get_cert_fingerprint(root_cert),
            "valid_until": root_cert.not_valid_after_utc.isoformat(),
        },
        "services": {},
    }

    # Спецификация сертификатов узлов платформы
    specs = [
        # 0. Промежуточный УЦ анклава (Enclave Intermediate CA - 3-уровневая иерархия X.509)
        {
            "name": "enclave-ca",
            "cert_filename": "enclave_ca.crt",
            "key_filename": "enclave_ca.key",
            "cn": "enclave-intermediate-ca",
            "role": "Enclave Intermediate CA",
            "san_dns": ["enclave-ca.internal", "localhost"],
            "san_ip": ["127.0.0.1"],
            "is_server": True,
            "is_client": True,
            "is_ca": True,
            "key_size": 4096,
            "validity_days": 90,
        },
        # 1. Банковский шлюз (Simulation API)
        {
            "name": "bank",
            "cert_filename": "bank.crt",
            "key_filename": "bank.key",
            "cn": "bank-simulation",
            "role": "bank_service",
            "san_dns": [
                "bank-simulation",
                "bank-service.internal",
                "simulation-api",
                "simulation-api.internal",
                "localhost",
            ],
            "san_ip": ["127.0.0.1"],
            "is_server": True,
            "is_client": True,
            "validity_days": 365,
        },
        # 2. Сервер Администратора (Admin Server)
        {
            "name": "admin-server",
            "exact_dns_names": True,
            "cert_filename": "admin_server.crt",
            "key_filename": "admin_server.key",
            "cn": "admin-server",
            "role": "Security Operations",
            "san_dns": _dedupe(
                [
                    "admin-server",
                    "admin-server.internal",
                    local_admin_domain,
                    public_admin_domain,
                    "localhost",
                ]
            ),
            "san_ip": ["127.0.0.1"],
            "is_server": True,
            "is_client": True,
            "validity_days": 365,
        },
        # Публичный TLS границы. Это не ключ подписи JWT.
        {
            "name": "caddy",
            "exact_dns_names": True,
            "cert_filename": "caddy.crt",
            "key_filename": "caddy.key",
            "cn": public_admin_domain,
            "role": "edge_tls",
            "san_dns": _dedupe(
                [
                    public_admin_domain,
                    local_admin_domain,
                    "localhost",
                ]
            ),
            "san_ip": ["127.0.0.1"],
            "is_server": True,
            "is_client": False,
            "validity_days": 365,
        },
        # Существующий PEM-комплект клиента администратора.
        {
            "name": "admin-client",
            "cert_filename": "admin_client.crt",
            "key_filename": "admin_client.key",
            "cn": "superadmin-workstation",
            "role": "admin_operator",
            "san_dns": ["localhost"],
            "minimum_remaining": datetime.timedelta(),
            "reuse_only": True,
        },
        # 4. PostgreSQL Database
        {
            "name": "postgres",
            "cert_filename": "postgres.crt",
            "key_filename": "postgres.key",
            "cn": "postgres-db",
            "role": "database",
            "san_dns": ["postgres-db", "localhost"],
            "san_ip": ["127.0.0.1"],
            "is_server": True,
            "is_client": False,
            "validity_days": 365,
        },
        # 5. Redis Server
        {
            "name": "redis",
            "cert_filename": "redis.crt",
            "key_filename": "redis.key",
            "cn": "redis-server",
            "role": "cache_and_security",
            "san_dns": ["redis", "redis-server", "localhost"],
            "san_ip": ["127.0.0.1"],
            "is_server": True,
            "is_client": True,
            "validity_days": 365,
        },
        # 6. MinIO Object Storage
        {
            "name": "minio",
            "cert_filename": "minio.crt",
            "key_filename": "minio.key",
            "cn": "minio",
            "role": "object_storage",
            "san_dns": ["minio", "minio-server", "localhost"],
            "san_ip": ["127.0.0.1"],
            "is_server": True,
            "is_client": False,
            "validity_days": 365,
        },
        # 7. Внутренний TLS-сертификат прокси Caddy для межсервисных имён *.internal
        {
            "name": "caddy-internal",
            "cert_filename": "caddy_internal.crt",
            "key_filename": "caddy_internal.key",
            "cn": "caddy-internal",
            "role": "internal_proxy",
            "san_dns": [
                "simulation-api.internal",
                "bank-service.internal",
                "admin-server.internal",
            ],
            "san_ip": [],
            "is_server": True,
            "is_client": False,
            "validity_days": 365,
        },
        # 8. Клиентский сертификат рантайма агента для шлюза симуляций
        {
            "name": "runtime-sim",
            "cert_filename": "runtime_sim.crt",
            "key_filename": "runtime_sim.key",
            "cn": "agent-runtime-sim",
            "role": "AI Autonomous Financial Agent",
            "san_dns": ["agent-runtime-sim", "localhost"],
            "san_ip": ["127.0.0.1"],
            "is_server": False,
            "is_client": True,
            "validity_days": 365,
        },
        # 9. Отдельный клиентский сертификат рантайма агента только для чтения RAG
        {
            "name": "rag-runtime",
            "cert_filename": "rag_runtime.crt",
            "key_filename": "rag_runtime.key",
            "cn": "agent-runtime-rag",
            "role": "Financial AI RAG Reader",
            "san_dns": ["agent-runtime-rag", "localhost"],
            "san_ip": ["127.0.0.1"],
            "is_server": False,
            "is_client": True,
            "validity_days": 365,
        },
    ]

    isolate_keys = os.getenv("ISOLATE_PRIVATE_KEYS", "false").lower() in ("true", "1")
    env_revoke_serials = _parse_revoke_serials_env()
    revoked_serials = (
        set()
        if force
        else _collect_revoked_serials(ca_engine, root_cert, export_path, env_revoke_serials)
    )
    resolved_keys: dict[str, Path | None] = {}
    now = datetime.datetime.now(datetime.UTC)

    print("\n[*] Выпуск и обновление сервисных сертификатов:")
    for spec in specs:
        cert_file = export_path / spec["cert_filename"]
        key_file = export_path / spec["key_filename"]

        if not force:
            reusable = _find_reusable_material(spec, root_cert, export_path, revoked_serials, now)
            if reusable is not None:
                existing_cert, matched_cert_path, matched_key_path = reusable
                _copy_file_if_different(matched_cert_path, cert_file)
                resolved_keys[spec["name"]] = matched_key_path
                expire_str = existing_cert.not_valid_after_utc.strftime("%Y-%m-%d")
                print(f"  [✓] {spec['name']:<14} Сертификат валиден (до {expire_str})")
                manifest["services"][spec["name"]] = {
                    "cert": str(cert_file),
                    "serial": existing_cert.serial_number,
                    "status": "VALID",
                }
                continue

        if spec.get("reuse_only"):
            print(f"  [*] {spec['name']:<14} Выпуск выполняется отдельно по запросу от устройства")
            continue

        previous_serial = None if force else _previous_issued_serial(spec, root_cert, export_path)

        cert, key = issuer.issue_certificate(
            common_name=spec["cn"],
            role=spec["role"],
            san_dns_names=spec.get("san_dns"),
            san_ip_addresses=spec.get("san_ip"),
            validity_days=spec["validity_days"],
            key_size=spec.get("key_size", 2048),
            is_server=spec["is_server"],
            is_client=spec["is_client"],
            is_ca=spec.get("is_ca", False),
        )

        issuer.save_cert_and_key(cert, key, cert_file, key_file)
        if previous_serial is not None and previous_serial != cert.serial_number:
            ca_engine.revoke_serial(previous_serial)
        if spec["name"] == "enclave-ca" and key_file.exists():
            key_file.unlink()
            resolved_keys[spec["name"]] = None
        else:
            resolved_keys[spec["name"]] = key_file
        fp = get_cert_fingerprint(cert)
        print(f"  [+] {spec['name']:<14} Выпущен новый сертификат (Serial: {cert.serial_number}, FP: {fp[:17]}...)")

        manifest["services"][spec["name"]] = {
            "cert": str(cert_file),
            "key": str(key_file),
            "serial": cert.serial_number,
            "fingerprint": fp,
            "status": "ISSUED",
        }

    for serial in sorted(env_revoke_serials):
        ca_engine.revoke_serial(serial)
    crl_export_target = export_path / "ca.crl"
    ca_engine.write_certificate_revocation_list(crl_export_target)
    print(f"[+] Список отзыва ca.crl записан -> {crl_export_target}")

    # 3. Специальная адаптация под структуру томов MinIO
    minio_dir = export_path / "minio"
    minio_cas = minio_dir / "CAs"
    minio_cas.mkdir(parents=True, exist_ok=True)
    minio_key_src = resolved_keys["minio"]
    assert minio_key_src is not None
    _copy_file_if_different(export_path / "minio.crt", minio_dir / "public.crt")
    _copy_file_if_different(minio_key_src, minio_dir / "private.key")
    _copy_file_if_different(export_path / "ca.crt", minio_cas / "ca.crt")
    print("[+] Структура каталогов для MinIO успешно синхронизирована (certs/minio).")

    # 4. Обратная совместимость с именами server.crt / server.key и client.crt / client.key
    admin_server_reissued = manifest["services"]["admin-server"]["status"] == "ISSUED"
    if not (export_path / "server.crt").exists() or force or admin_server_reissued:
        _copy_file_if_different(export_path / "admin_server.crt", export_path / "server.crt")
    if not isolate_keys and (
        not (export_path / "server.key").exists() or force or admin_server_reissued
    ):
        admin_server_key_src = resolved_keys["admin-server"]
        assert admin_server_key_src is not None
        _copy_file_if_different(admin_server_key_src, export_path / "server.key")

    # Вычисляет публичный SHA-256 отпечаток DER сертификата чтения RAG для admin-server.
    rag_cert = x509.load_pem_x509_certificate((export_path / "rag_runtime.crt").read_bytes())
    rag_sha256 = rag_cert.fingerprint(hashes.SHA256()).hex().lower()
    rag_sha_path = export_path / "rag_runtime.sha256"
    expected_rag_sha_text = f"{rag_sha256}\n"
    if not rag_sha_path.is_file() or rag_sha_path.read_text(encoding="utf-8") != expected_rag_sha_text:
        rag_sha_path.write_text(expected_rag_sha_text, encoding="utf-8")
    if "rag-runtime" in manifest["services"]:
        manifest["services"]["rag-runtime"]["sha256"] = rag_sha256

    # 5. Изолированные директории томов PKI (SEC-02 Zero-Trust Volume Isolation)
    # ca_public: публичный корневой сертификат и публичный отпечаток RAG клиента
    ca_public_dir = export_path / "ca_public"
    ca_public_dir.mkdir(parents=True, exist_ok=True)
    _copy_file_if_different(export_path / "ca.crt", ca_public_dir / "ca.crt")
    _copy_file_if_different(export_path / "ca.crl", ca_public_dir / "ca.crl")
    _copy_file_if_different(export_path / "rag_runtime.sha256", ca_public_dir / "rag_runtime.sha256")

    # bank_certs: сертификаты банковского сервиса и публичный CA
    bank_dir = export_path / "bank_certs"
    bank_dir.mkdir(parents=True, exist_ok=True)
    bank_key_src = resolved_keys["bank"]
    assert bank_key_src is not None
    _copy_file_if_different(export_path / "ca.crt", bank_dir / "ca.crt")
    _copy_file_if_different(export_path / "ca.crl", bank_dir / "ca.crl")
    _copy_file_if_different(export_path / "bank.crt", bank_dir / "bank.crt")
    _copy_file_if_different(bank_key_src, bank_dir / "bank.key")

    # admin_certs: сертификаты сервера администратора и отпечаток RAG клиента (БЕЗ admin_client.key!)
    admin_dir = export_path / "admin_certs"
    admin_dir.mkdir(parents=True, exist_ok=True)
    admin_server_key_src = resolved_keys["admin-server"]
    assert admin_server_key_src is not None
    _copy_file_if_different(export_path / "ca.crt", admin_dir / "ca.crt")
    _copy_file_if_different(export_path / "ca.crl", admin_dir / "ca.crl")
    _copy_file_if_different(export_path / "admin_server.crt", admin_dir / "admin_server.crt")
    _copy_file_if_different(admin_server_key_src, admin_dir / "admin_server.key")
    _copy_file_if_different(export_path / "rag_runtime.sha256", admin_dir / "rag_runtime.sha256")

    # edge_certs: только сертификат публичного TLS. Ключа JWT здесь нет.
    edge_dir = export_path / "edge_certs"
    edge_dir.mkdir(parents=True, exist_ok=True)
    caddy_key_src = resolved_keys["caddy"]
    assert caddy_key_src is not None
    _copy_file_if_different(export_path / "ca.crt", edge_dir / "ca.crt")
    _copy_file_if_different(export_path / "caddy.crt", edge_dir / "caddy.crt")
    _copy_file_if_different(caddy_key_src, edge_dir / "caddy.key")

    # caddy_internal_certs: отдельный сертификат Caddy для внутренних имён *.internal.
    caddy_internal_dir = export_path / "caddy_internal_certs"
    caddy_internal_dir.mkdir(parents=True, exist_ok=True)
    caddy_internal_key_src = resolved_keys["caddy-internal"]
    assert caddy_internal_key_src is not None
    _copy_file_if_different(export_path / "ca.crt", caddy_internal_dir / "ca.crt")
    _copy_file_if_different(export_path / "caddy_internal.crt", caddy_internal_dir / "caddy_internal.crt")
    _copy_file_if_different(caddy_internal_key_src, caddy_internal_dir / "caddy_internal.key")

    # agent_runtime_certs: клиентские ключи рантайма и только открытые сертификаты серверов.
    agent_runtime_dir = export_path / "agent_runtime_certs"
    agent_runtime_dir.mkdir(parents=True, exist_ok=True)
    runtime_sim_key_src = resolved_keys["runtime-sim"]
    rag_runtime_key_src = resolved_keys["rag-runtime"]
    assert runtime_sim_key_src is not None and rag_runtime_key_src is not None
    _copy_file_if_different(export_path / "ca.crt", agent_runtime_dir / "ca.crt")
    _copy_file_if_different(export_path / "bank.crt", agent_runtime_dir / "bank.crt")
    _copy_file_if_different(export_path / "admin_server.crt", agent_runtime_dir / "admin_server.crt")
    _copy_file_if_different(export_path / "runtime_sim.crt", agent_runtime_dir / "runtime_sim.crt")
    _copy_file_if_different(runtime_sim_key_src, agent_runtime_dir / "runtime_sim.key")
    _copy_file_if_different(export_path / "rag_runtime.crt", agent_runtime_dir / "rag_runtime.crt")
    _copy_file_if_different(rag_runtime_key_src, agent_runtime_dir / "rag_runtime.key")

    # enclave_certs: изолированное хранилище ключей промежуточного УЦ Анклава
    enclave_dir = export_path / "enclave_certs"
    enclave_dir.mkdir(parents=True, exist_ok=True)
    _copy_file_if_different(export_path / "ca.crt", enclave_dir / "ca.crt")
    _copy_file_if_different(export_path / "enclave_ca.crt", enclave_dir / "enclave_ca.crt")
    enclave_certificate = x509.load_pem_x509_certificate((export_path / "enclave_ca.crt").read_bytes())
    enclave_public = enclave_certificate.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    enclave_pub_path = enclave_dir / "enclave_public.pem"
    if not enclave_pub_path.is_file() or enclave_pub_path.read_bytes() != enclave_public:
        enclave_pub_path.write_bytes(enclave_public)

    # postgres_certs: изолированное хранилище ключей и сертификатов PostgreSQL (SEC-02)
    postgres_dir = export_path / "postgres_certs"
    postgres_dir.mkdir(parents=True, exist_ok=True)
    postgres_key_src = resolved_keys["postgres"]
    assert postgres_key_src is not None
    _copy_file_if_different(export_path / "ca.crt", postgres_dir / "ca.crt")
    _copy_file_if_different(export_path / "postgres.crt", postgres_dir / "postgres.crt")
    _copy_file_if_different(postgres_key_src, postgres_dir / "postgres.key")

    # redis_certs: изолированное хранилище ключей и сертификатов Redis (SEC-02)
    redis_dir = export_path / "redis_certs"
    redis_dir.mkdir(parents=True, exist_ok=True)
    redis_key_src = resolved_keys["redis"]
    assert redis_key_src is not None
    _copy_file_if_different(export_path / "ca.crt", redis_dir / "ca.crt")
    _copy_file_if_different(export_path / "redis.crt", redis_dir / "redis.crt")
    _copy_file_if_different(redis_key_src, redis_dir / "redis.key")

    # minio_certs: изолированное хранилище ключей и сертификатов MinIO (SEC-02)
    minio_export_dir = export_path / "minio_certs"
    minio_export_dir.mkdir(parents=True, exist_ok=True)
    _copy_file_if_different(export_path / "ca.crt", minio_export_dir / "ca.crt")
    minio_sub = minio_export_dir / "minio"
    minio_sub.mkdir(parents=True, exist_ok=True)
    minio_sub_cas = minio_sub / "CAs"
    minio_sub_cas.mkdir(parents=True, exist_ok=True)
    _copy_file_if_different(export_path / "minio.crt", minio_sub / "public.crt")
    _copy_file_if_different(minio_key_src, minio_sub / "private.key")
    _copy_file_if_different(export_path / "ca.crt", minio_sub_cas / "ca.crt")

    # admin_client_certs: изолированное хранилище ключей супер-администратора
    admin_client_dir = export_path / "admin_client_certs"
    admin_client_key_src = resolved_keys.get("admin-client")
    if admin_client_key_src is not None:
        admin_client_cert_src = export_path / "admin_client.crt"
        _copy_file_if_different(export_path / "ca.crt", admin_client_dir / "ca.crt")
        _copy_file_if_different(admin_client_cert_src, admin_client_dir / "admin_client.crt")
        _copy_file_if_different(admin_client_key_src, admin_client_dir / "admin_client.key")
        _copy_file_if_different(admin_client_cert_src, export_path / "client.crt")
        if not isolate_keys:
            _copy_file_if_different(admin_client_key_src, export_path / "admin_client.key")
            _copy_file_if_different(admin_client_key_src, export_path / "client.key")
            _copy_file_if_different(admin_client_cert_src, admin_client_dir / "client.crt")
            _copy_file_if_different(admin_client_key_src, admin_client_dir / "client.key")

    # Копирование в выделенные целевые тома из переменных окружения
    dedicated_mounts = {
        "CA_PUBLIC_DIR": (ca_public_dir, ["ca.crt", "ca.crl", "rag_runtime.sha256"]),
        "BANK_CERTS_DIR": (bank_dir, ["ca.crt", "ca.crl", "bank.crt", "bank.key"]),
        "ENCLAVE_CERTS_DIR": (enclave_dir, ["ca.crt", "enclave_ca.crt", "enclave_public.pem"]),
        "ADMIN_CERTS_DIR": (
            admin_dir,
            ["ca.crt", "ca.crl", "admin_server.crt", "admin_server.key", "rag_runtime.sha256"],
        ),
        "EDGE_CERTS_DIR": (
            edge_dir,
            ["ca.crt", "caddy.crt", "caddy.key"],
        ),
        "CADDY_INTERNAL_CERTS_DIR": (
            caddy_internal_dir,
            ["ca.crt", "caddy_internal.crt", "caddy_internal.key"],
        ),
        "AGENT_RUNTIME_CERTS_DIR": (
            agent_runtime_dir,
            [
                "ca.crt",
                "bank.crt",
                "admin_server.crt",
                "runtime_sim.crt",
                "runtime_sim.key",
                "rag_runtime.crt",
                "rag_runtime.key",
            ],
        ),
        "POSTGRES_CERTS_DIR": (
            postgres_dir,
            ["ca.crt", "postgres.crt", "postgres.key"],
        ),
        "REDIS_CERTS_DIR": (
            redis_dir,
            ["ca.crt", "redis.crt", "redis.key"],
        ),
        "MINIO_CERTS_DIR": (
            minio_export_dir,
            ["ca.crt"],
        ),
    }
    if admin_client_key_src is not None:
        dedicated_mounts["ADMIN_CLIENT_CERTS_DIR"] = (
            admin_client_dir,
            ["ca.crt", "admin_client.crt", "admin_client.key"],
        )
    for env_var, (src_d, file_list) in dedicated_mounts.items():
        dst_path_str = os.getenv(env_var)
        if dst_path_str:
            dst_p = Path(dst_path_str).resolve()
            dst_p.mkdir(parents=True, exist_ok=True)
            for fname in file_list:
                _copy_file_if_different(src_d / fname, dst_p / fname)

    minio_dst_env = os.getenv("MINIO_CERTS_DIR")
    if minio_dst_env:
        minio_dst_root = Path(minio_dst_env).resolve()
        minio_src_tree = minio_export_dir / "minio"
        if minio_src_tree.is_dir() and minio_dst_root != minio_export_dir.resolve():
            minio_target = minio_dst_root / "minio"
            (minio_target / "CAs").mkdir(parents=True, exist_ok=True)
            _copy_file_if_different(minio_src_tree / "public.crt", minio_target / "public.crt")
            _copy_file_if_different(minio_src_tree / "private.key", minio_target / "private.key")
            _copy_file_if_different(minio_src_tree / "CAs" / "ca.crt", minio_target / "CAs" / "ca.crt")

    # copyfile не переносит режим, поэтому каждый закрытый ключ получает 0600 отдельно.
    restrict_private_key_permissions(export_path)
    for env_var in dedicated_mounts:
        dedicated_path = os.getenv(env_var)
        if dedicated_path:
            restrict_private_key_permissions(Path(dedicated_path))
            owner = KEY_OWNER_BY_DIRECTORY.get(env_var)
            if owner is not None:
                assign_private_key_owner(Path(dedicated_path), owner[0], owner[1])

    # Изоляция закрытых ключей от общего корня раздела certs_data в Docker (SEC-02: Zero-Trust Key Isolation)
    # Закрытые ключи сервисов доступны исключительно через специализированные изолированные тома:
    # bank_certs, admin_certs, enclave_certs, admin_client_certs.
    if isolate_keys:
        for f_to_remove in [
            "admin_client.key",
            "client.key",
            "enclave_ca.key",
            "bank.key",
            "admin_server.key",
            "server.key",
            "caddy.key",
            "caddy_internal.key",
            "runtime_sim.key",
            "rag_runtime.key",
            "postgres.key",
            "redis.key",
            "minio.key",
        ]:
            target_f = export_path / f_to_remove
            if target_f.exists():
                target_f.unlink()
        for key_path in export_path.rglob("*"):
            if key_path.is_file() and key_path.name.endswith(".key"):
                key_path.unlink()
        dedicated_client_dir = os.getenv("ADMIN_CLIENT_CERTS_DIR")
        if dedicated_client_dir and Path(dedicated_client_dir).resolve() != admin_client_dir.resolve():
            if admin_client_dir.exists():
                shutil.rmtree(admin_client_dir, ignore_errors=True)
        print(
            "[+] SEC-02: Закрытые ключи сервисов успешно изолированы от общего тома certs_data."
        )

    print("\n[✓] Инициализация PKI успешно завершена. Все сервисы обеспечены доверенными сертификатами.")
    print("=================================================================\n")
    return manifest


if __name__ == "__main__":
    default_data = os.getenv("ROOT_CA_DATA_DIR", "/data/ca")
    default_export = os.getenv("SHARED_CERTS_DIR", "/shared_certs")

    force_flag = os.getenv("FORCE_REGENERATE", "false").lower() in ("true", "1")
    bootstrap_pki(default_data, default_export, force=force_flag)
