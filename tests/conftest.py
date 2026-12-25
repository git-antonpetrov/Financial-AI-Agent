"""
tests/conftest.py

Глобальная конфигурация Pytest для тестов Financial-AI-Agent.
Настраивает тестовые криптографические ключи, сертификаты на диске и параметры окружения
для соответствия модели Zero-Trust без использования небезопасных in-memory фолбэков в проде.
"""

import os
import sys
import tempfile
import datetime
from functools import lru_cache
import chromadb  # noqa: F401  # Интеграция публикации использует настоящий EphemeralClient до установки заглушек.
import fastapi  # noqa: F401  # Гарантируем предзагрузку реального пакета FastAPI из site-packages
import litellm  # noqa: F401  # Гарантируем предзагрузку реального пакета LiteLLM
import asyncpg  # noqa: F401  # Гарантируем предзагрузку реального пакета asyncpg
import pytest
from pathlib import Path
from tests.helpers.memory_redis import MemoryRedis
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# 1. Генерация доверенного Root CA
_ca_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
    backend=default_backend(),
)
_now = datetime.datetime.now(datetime.timezone.utc)
_ca_subject = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Financial AI Agent Core"),
    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Root Security Authority"),
    x509.NameAttribute(NameOID.COMMON_NAME, "Financial AI Agent Root CA"),
])
_ca_cert = (
    x509.CertificateBuilder()
    .subject_name(_ca_subject)
    .issuer_name(_ca_subject)
    .public_key(_ca_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(_now - datetime.timedelta(days=1))
    .not_valid_after(_now + datetime.timedelta(days=3650))
    .add_extension(x509.BasicConstraints(ca=True, path_length=2), critical=True)
    .add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    .sign(_ca_key, hashes.SHA256(), default_backend())
)

_ca_cert_pem = _ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
_ca_key_pem = _ca_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption(),
).decode("utf-8")

# 2. Выпуск сертификата Admin Server (подписан Root CA)
_server_key = rsa.generate_private_key(65537, 2048, default_backend())
_server_subject = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Financial AI Test"),
    x509.NameAttribute(NameOID.COMMON_NAME, "admin-server.test"),
])
_server_cert = (
    x509.CertificateBuilder()
    .subject_name(_server_subject)
    .issuer_name(_ca_subject)
    .public_key(_server_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(_now - datetime.timedelta(days=1))
    .not_valid_after(_now + datetime.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=True,
            key_encipherment=True,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    .sign(_ca_key, hashes.SHA256(), default_backend())
)
_server_cert_pem = _server_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
_server_key_pem = _server_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption(),
).decode("utf-8")
_server_pub_pem = _server_key.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
).decode("utf-8")

# 3. Сохранение сертификатов и ключей на диск для строгого Zero-Trust режима (требующего файлы)
_test_certs = tempfile.TemporaryDirectory(prefix="fin_ai_test_pki_")
_certs_dir = Path(_test_certs.name)
(_certs_dir / "ca.crt").write_text(_ca_cert_pem, encoding="utf-8")
(_certs_dir / "ca.key").write_text(_ca_key_pem, encoding="utf-8")
(_certs_dir / "admin_server.crt").write_text(_server_cert_pem, encoding="utf-8")
(_certs_dir / "admin_server.key").write_text(_server_key_pem, encoding="utf-8")

_DEFAULT_ENV = {
    "ROOT_CA_CERT_PATH": str(_certs_dir / "ca.crt"),
    "JWT_PRIVATE_KEY_PATH": str(_certs_dir / "admin_server.key"),
    "JWT_PUBLIC_KEY_PATH": str(_certs_dir / "admin_server.crt"),
    "SERVER_CERT_PATH": str(_certs_dir / "admin_server.crt"),
    "SERVER_KEY_PATH": str(_certs_dir / "admin_server.key"),
    "JWT_PRIVATE_KEY": _server_key_pem,
    "JWT_PUBLIC_KEY": _server_pub_pem,
    "SERVER_CERT": _server_cert_pem,
    "DATA_ENCRYPTION_KEY": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "ROOT_CA_PASSPHRASE": "test-secret-ca-passphrase-4096-long",
    "ADMIN_PASSWORD": "TestAdminPassword123!",
    "ADMIN_TOTP_SECRET": "JBSWY3DPEHPK3PXP",
    "POSTGRES_PASSWORD": "test_postgres_secret",
    "FINANCIAL_AGENT_CERTS_CACHE_DIR": str(_certs_dir),
    "SSL_CERT_FILE": str(_certs_dir / "ca.crt"),
}

# Экспортируем в os.environ сразу при импорте conftest (до импорта любого теста)
for k, v in _DEFAULT_ENV.items():
    if k not in os.environ:
        os.environ[k] = v

# Тестовый процесс не наследует боевые флаги окружения разработчика.
os.environ["REQUIRE_MTLS"] = "false"
os.environ["REQUIRE_2FA"] = "false"
os.environ["MINIO_SECURE"] = "false"
os.environ["MINIO_SSE_ENABLED"] = "false"
os.environ["STRICT_SECURITY"] = "false"
os.environ["AUTH_FAIL_CLOSED"] = "false"
os.environ["REDIS_CONNECT_TIMEOUT"] = "0.3"
os.environ["PROXY_RAG_SECRET"] = "test-unit-rag-proxy-secret-32b!"
os.environ["PROXY_APP_SECRET"] = "test-unit-proxy-secret-32b!"
os.environ["SSL_CERT_FILE"] = str(_certs_dir / "ca.crt")
os.environ["REDIS_HOST"] = "127.0.0.1"
os.environ["REDIS_SSL"] = "false"
os.environ["POSTGRES_SSLMODE"] = "verify-full"


@pytest.fixture(autouse=True)
def isolate_workstation_keys(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Останавливает тест до вызова инструментов регистрации Windows или открытия ключа TPM."""
    # Изолированные серверные тесты могут запускаться без исходников клиента.
    if "src.admin.client.backend" not in sys.modules and "admin_client" not in request.path.parts:
        return

    from src.admin.client.backend.platforms.windows import keys as windows_keys
    from src.admin.client.backend.platforms.windows.tpm import HardwareSigningBridge

    def reject(*args: object, **kwargs: object) -> None:
        """Требует явной изоляции операций с ключами в проверяемом сценарии."""
        pytest.fail("Тест попытался обратиться к ключам рабочего профиля Windows")

    monkeypatch.setattr(windows_keys, "windows_system_binary", reject)
    monkeypatch.setattr(HardwareSigningBridge, "_init_tpm_key", reject)


_SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src"


@lru_cache(maxsize=None)
def _is_source_module(filename: str) -> bool:
    """Определяет принадлежность модуля исходникам этой рабочей копии."""
    return Path(filename).is_relative_to(_SOURCE_ROOT)


@pytest.fixture(autouse=True)
def reset_in_memory_rate_limit_state():
    """Очищает локальные словари rate limiting и TOTP replay между тестами."""
    rate_limit_mod = sys.modules.get("src.admin.servers.app.security.rate_limit")
    if rate_limit_mod is not None:
        rate_limit_mod._in_memory_rate_limits.clear()
        rate_limit_mod._in_memory_login_failures.clear()
        rate_limit_mod._in_memory_totp_replays.clear()
    yield
    rate_limit_mod = sys.modules.get("src.admin.servers.app.security.rate_limit")
    if rate_limit_mod is not None:
        rate_limit_mod._in_memory_rate_limits.clear()
        rate_limit_mod._in_memory_login_failures.clear()
        rate_limit_mod._in_memory_totp_replays.clear()


@pytest.fixture(autouse=True)
def disable_live_redis(monkeypatch):
    """Подменяет живые клиенты Redis, чтобы тесты не ждали молчащий порт."""
    client = MemoryRedis()
    for module in list(sys.modules.values()):
        module_file = getattr(module, "__file__", None)
        if not module_file or not _is_source_module(str(module_file)):
            continue
        if hasattr(module, "redis_blacklist"):
            monkeypatch.setattr(module, "redis_blacklist", client, raising=False)
        if hasattr(module, "redis_client"):
            monkeypatch.setattr(module, "redis_client", client, raising=False)


def pytest_configure(config):
    """Хук конфигурации pytest: гарантирует наличие всех необходимых переменных окружения."""
    for k, v in _DEFAULT_ENV.items():
        if k not in os.environ:
            os.environ[k] = v


@pytest.fixture(scope="session", autouse=True)
def setup_test_crypto_environment_session():
    """
    Сессионная фикстура pytest для установки валидных тестовых ключей окружения
    (JWT_PRIVATE_KEY, DATA_ENCRYPTION_KEY, ROOT_CA_PASSPHRASE), чтобы все тесты
    проходили в strict production режиме.
    """
    for k, v in _DEFAULT_ENV.items():
        os.environ[k] = v
    yield


@pytest.fixture(scope="session")
def pki_test_dir() -> Path:
    """Возвращает временный каталог CA текущего запуска без обращения к окружению оператора."""
    return _certs_dir


@pytest.fixture(autouse=True)
def setup_test_crypto_environment(monkeypatch):
    """Автоматическая фикстура для поддержания базовых переменных окружения и изоляции тестов."""
    try:
        (_certs_dir / "ca.crt").write_text(_ca_cert_pem, encoding="utf-8")
        (_certs_dir / "ca.key").write_text(_ca_key_pem, encoding="utf-8")
        (_certs_dir / "admin_server.crt").write_text(_server_cert_pem, encoding="utf-8")
        (_certs_dir / "admin_server.key").write_text(_server_key_pem, encoding="utf-8")
    except Exception:
        pass
    from src.admin.servers.shared.security import signatures, x509

    monkeypatch.setattr(x509, "_trusted_root_ca_cache", x509.parse_x509_certificate(_ca_cert_pem))
    monkeypatch.setattr(signatures, "_admin_nonces_memory", {})
    yield


@pytest.fixture(autouse=True)
def setup_test_fastapi_db(monkeypatch):
    """Обеспечивает валидную асинхронную сессию БД для тестов эндпоинтов FastAPI."""
    from unittest.mock import MagicMock

    apps = []
    overridden_deps = []
    registry_store_restore = None
    try:
        for mod in [
            "redis",
            "psycopg2",
            "psycopg2.pool",
        ]:
            if mod not in sys.modules:
                try:
                    __import__(mod)
                except ImportError:
                    sys.modules[mod] = MagicMock()

        try:
            from src.admin.servers.app import app as srv_pkg
            if hasattr(srv_pkg, "app") and srv_pkg.app not in apps:
                apps.append(srv_pkg.app)
        except Exception:
            pass
        try:
            from src.admin.servers.rag.api import app as rag_pkg
            if hasattr(rag_pkg, "app") and rag_pkg.app not in apps:
                apps.append(rag_pkg.app)
        except Exception:
            pass

        all_get_dbs = set()
        for mod_name in [
            "src.admin.servers.shared.db.database",
            "src.admin.servers.app.db.database",
            "src.admin.servers.app.app",
            "src.admin.servers.rag.api.routers.search",
            "src.admin.servers.rag.api.routers.runtime",
        ]:
            try:
                mod = sys.modules.get(mod_name)
                if mod is None:
                    __import__(mod_name)
                    mod = sys.modules.get(mod_name)
                if mod and hasattr(mod, "get_db"):
                    all_get_dbs.add(getattr(mod, "get_db"))
            except Exception:
                pass

        class InMemoryTestSession:
            def __init__(self):
                self.logs = []

            def get_bind(self):
                return None

            def add(self, obj):
                if not hasattr(obj, "id") or obj.id is None:
                    obj.id = len(self.logs) + 1
                self.logs.append(obj)

            async def commit(self):
                pass

            async def refresh(self, obj):
                pass

            async def rollback(self):
                pass

            async def delete(self, obj):
                if obj in self.logs:
                    self.logs.remove(obj)

            async def execute(self, q, *args, **kwargs):
                m = MagicMock()
                m.scalar_one_or_none.return_value = None
                m.scalars.return_value.first.return_value = self.logs[-1] if self.logs else None
                m.scalars.return_value.all.return_value = self.logs
                return m

        test_sess = InMemoryTestSession()

        from contextlib import asynccontextmanager
        from unittest.mock import AsyncMock

        @asynccontextmanager
        async def _mock_engine_begin(*args, **kwargs):
            mock_conn = AsyncMock()
            mock_conn.run_sync = AsyncMock()
            yield mock_conn

        @asynccontextmanager
        async def _mock_async_session(*args, **kwargs):
            yield test_sess

        async def _mock_revocation_listener(*args, **kwargs):
            return

        for mod_name in [
            "src.admin.servers.app.app",
            "src.admin.servers.app.db.database",
            "src.admin.servers.shared.db.database",
            "src.admin.servers.rag.api.app",
        ]:
            mod = sys.modules.get(mod_name)
            if mod:
                if hasattr(mod, "engine"):
                    monkeypatch.setattr(mod.engine, "begin", _mock_engine_begin)
                if hasattr(mod, "async_session"):
                    monkeypatch.setattr(mod, "async_session", _mock_async_session)
                if hasattr(mod, "run_revocation_listener"):
                    monkeypatch.setattr(mod, "run_revocation_listener", _mock_revocation_listener)
                if hasattr(mod, "minio_client") and not isinstance(getattr(mod, "minio_client"), MagicMock):
                    mock_minio = MagicMock()
                    mock_minio.bucket_exists.return_value = True
                    monkeypatch.setattr(mod, "minio_client", mock_minio)
                    registry_store_mod = sys.modules.get("src.admin.servers.app.services.registry_store")
                    if registry_store_mod and hasattr(registry_store_mod, "set_minio_client"):
                        if registry_store_restore is None:
                            registry_store_restore = (
                                registry_store_mod,
                                getattr(registry_store_mod, "_minio_client", None),
                            )
                        registry_store_mod.set_minio_client(mock_minio)

        def _override_routes(target_app, routes):
            for route in routes:
                if hasattr(route, "dependant") and hasattr(route.dependant, "dependencies"):
                    for dep in route.dependant.dependencies:
                        if getattr(dep.call, "__name__", "") == "get_db":
                            target_app.dependency_overrides[dep.call] = lambda: test_sess
                            overridden_deps.append((target_app, dep.call))
                            all_get_dbs.add(dep.call)
                if hasattr(route, "routes"):
                    _override_routes(target_app, route.routes)
                orig = getattr(route, "original_router", None)
                if orig is not None and hasattr(orig, "routes"):
                    _override_routes(target_app, orig.routes)

        for target_app in apps:
            _override_routes(target_app, target_app.routes)
            for gdb in all_get_dbs:
                target_app.dependency_overrides[gdb] = lambda: test_sess
                overridden_deps.append((target_app, gdb))

    except Exception:
        pass
    try:
        yield
    finally:
        if registry_store_restore is not None:
            try:
                registry_store_mod, previous_minio = registry_store_restore
                registry_store_mod.set_minio_client(previous_minio)
            except Exception:
                pass
        try:
            for target_app, dep in overridden_deps:
                target_app.dependency_overrides.pop(dep, None)
        except Exception:
            pass


def pytest_addoption(parser):
    """
    Register command line option --timeout to enforce user safety requirement:
    pytest --timeout=30
    """
    try:
        parser.addoption(
            "--timeout",
            action="store",
            default=30.0,
            type=float,
            help="Timeout limit in seconds per test to prevent infinite socket or queue hangs",
        )
    except Exception:
        pass


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item):
    """Останавливает тест, который идёт дольше заданного предела."""
    import time

    raw_timeout = item.config.getoption("--timeout", default=30.0)
    start_time = time.monotonic()
    yield
    # Плагин pytest-timeout занимает тот же флаг и без аргумента отдаёт None.
    if raw_timeout is None:
        raw_timeout = 30.0
    timeout = float(raw_timeout)
    if timeout <= 0:
        return
    duration = time.monotonic() - start_time
    if duration > timeout:
        raise TimeoutError(f"Test '{item.name}' exceeded timeout limit of {timeout}s (took {duration:.2f}s)")

pytest_plugins = ["tests.helpers.pg_support"]
