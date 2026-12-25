"""
Модульные и интеграционные тесты для проверки двухфакторной аутентификации 2FA (RFC 6238 TOTP):
- Генерация секрета и URI подключения аутентификатора;
- Валидация 6-значных одноразовых кодов через pyotp и pure-python RFC 6238 fallback;
- Защита от Replay Attack (блокировка повторного ввода одного кода);
- Интеграция с эндпоинтом /login: требование 2FA, отклонение невалидных кодов;
- Эндпоинты /api/auth/2fa/status и /api/auth/2fa/setup.
"""

import time
import pytest
import pyotp

from fastapi.testclient import TestClient

from src.admin.servers.app.security import config
from src.admin.servers.app.app import app
from src.admin.servers.app.security import (
    create_access_token,
    generate_totp_secret,
    get_password_hash,
    settings,
    verify_totp_code,
)


class InMemoryRedisMock:
    """Имитатор Redis для тестирования 2FA, черного списка и защиты от replay-атак."""
    def __init__(self):
        self.store = {}

    def exists(self, key: str) -> bool:
        return key in self.store

    def get(self, key: str):
        return self.store.get(key)

    def setex(self, key: str, ttl: int, value: str):
        self.store[key] = value

    def set(self, key: str, value: str, nx: bool = False, ex: int | None = None):
        if nx and key in self.store:
            return None
        self.store[key] = value
        return True

    def delete(self, key: str):
        self.store.pop(key, None)

    def incr(self, key: str):
        val = int(self.store.get(key, 0)) + 1
        self.store[key] = str(val)
        return val

    def expire(self, key: str, ttl: int):
        pass

    def ttl(self, key: str) -> int:
        return 300 if key in self.store else -2


class MockAuditSession:
    """Имитатор AsyncSession для моделей AuditLog в памяти."""
    def __init__(self):
        self.logs = []

    def get_bind(self):
        return None

    def add(self, entry):
        if not hasattr(entry, "id") or entry.id is None:
            entry.id = len(self.logs) + 1
        if entry not in self.logs:
            self.logs.append(entry)

    async def commit(self):
        pass

    async def refresh(self, entry):
        pass

    async def rollback(self):
        pass

    async def delete(self, entry):
        if entry in self.logs:
            self.logs.remove(entry)

    async def execute(self, statement):
        class ScalarResult:
            def __init__(self, res_list):
                self._list = res_list
            def scalars(self):
                return self
            def all(self):
                return list(self._list)
            def first(self):
                return self._list[0] if self._list else None
        return ScalarResult(list(self.logs))


@pytest.fixture(autouse=True)
def setup_mock_db(monkeypatch: pytest.MonkeyPatch) -> None:
    """Изолирует запросы к БД через штатную зависимость FastAPI."""
    from src.admin.servers.app.db.database import get_db

    mock_session = MockAuditSession()
    monkeypatch.setitem(app.dependency_overrides, get_db, lambda: mock_session)


@pytest.fixture(autouse=True)
def setup_mock_redis(monkeypatch: pytest.MonkeyPatch) -> InMemoryRedisMock:
    """Изолирует хранилище Redis для каждого теста."""
    mock_redis = InMemoryRedisMock()
    monkeypatch.setattr(config, "redis_blacklist", mock_redis)
    monkeypatch.setattr(config, "redis_client", mock_redis)
    return mock_redis


def test_generate_and_verify_totp_code():
    """Проверяет генерацию секрета, вычисление и успешную проверку кода TOTP."""
    secret = generate_totp_secret()
    assert len(secret) >= 16

    totp = pyotp.TOTP(secret)
    current_code = totp.now()

    assert len(current_code) == 6
    assert current_code.isdigit()
    assert verify_totp_code(secret, current_code) is True


def test_verify_totp_invalid_inputs():
    """Проверяет отклонение некорректных форматов кода и неверных значений."""
    secret = generate_totp_secret()

    assert verify_totp_code(secret, "") is False
    assert verify_totp_code(secret, "12345") is False
    assert verify_totp_code(secret, "1234567") is False
    assert verify_totp_code(secret, "abcdef") is False
    assert verify_totp_code("", "123456") is False
    assert verify_totp_code(secret, "000000") is False


def test_totp_window_drift():
    """Проверяет допустимый дрейф времени (окно ±30 сек) и блокировку устаревших кодов."""
    secret = generate_totp_secret()
    totp = pyotp.TOTP(secret)

    # Текущий код валиден
    now = time.time()
    code_now = totp.at(now)
    assert verify_totp_code(secret, code_now) is True

    # Код со смещением +25 сек (в пределах 1 шага) валиден
    code_slight_drift = totp.at(now + 25)
    assert verify_totp_code(secret, code_slight_drift) is True

    # Код из далекого прошлого (10 минут назад) должен быть отклонен
    code_stale = totp.at(now - 600)
    assert verify_totp_code(secret, code_stale) is False


def test_pure_python_fallback_verification(monkeypatch):
    """Проверяет работу fallback-реализации RFC 6238 при отсутствии библиотеки pyotp."""
    secret = generate_totp_secret()
    totp = pyotp.TOTP(secret)
    code = totp.now()

    # Временно скрываем pyotp в модуле TOTP
    monkeypatch.setattr("src.admin.servers.app.security.totp.pyotp", None)

    # Верификация должна успешно отработать через стандартный алгоритм HMAC-SHA1
    assert verify_totp_code(secret, code) is True
    assert verify_totp_code(secret, "999999") is False


def test_login_enforces_2fa_and_rejects_missing_or_bad_code(monkeypatch):
    """Интеграционный тест: требование 2FA при входе администратора."""
    from src.admin.servers.app.app import app
    client = TestClient(app)

    test_password = "SecurePassword123!"
    test_totp_secret = pyotp.random_base32()

    # Настраиваем сервер с паролем и активным 2FA секретом
    monkeypatch.setattr(settings, "ADMIN_PASSWORD_HASH", get_password_hash(test_password))
    monkeypatch.setattr(settings, "ADMIN_TOTP_SECRET", test_totp_secret)
    monkeypatch.setattr(settings, "REQUIRE_2FA", True)

    # 1. Запрос на вход без 2FA кода -> 401 и заголовок X-2FA-Required
    res_no_otp = client.post("/login", data={"username": "admin", "password": test_password})
    assert res_no_otp.status_code == 401
    assert "2FA code required" in res_no_otp.json().get("detail", "")
    assert res_no_otp.headers.get("x-2fa-required") == "true"

    # 2. Запрос с неверным 2FA кодом -> 401
    res_bad_otp = client.post(
        "/login",
        data={"username": "admin", "password": test_password, "otp_code": "000000"}
    )
    assert res_bad_otp.status_code == 401
    assert "Invalid 2FA TOTP code" in res_bad_otp.json().get("detail", "")

    # 3. Запрос с валидным 2FA кодом -> 200 и выдача access + refresh токенов
    valid_code = pyotp.TOTP(test_totp_secret).now()
    res_good_otp = client.post(
        "/login",
        data={"username": "admin", "password": test_password, "otp_code": valid_code}
    )
    assert res_good_otp.status_code == 200
    assert res_good_otp.headers.get("cache-control") == "no-store"
    data = res_good_otp.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["role"] == "superadmin"


def test_login_totp_replay_attack_blocked(monkeypatch):
    """Проверяет защиту от Replay Attack: один и тот же код нельзя применить дважды."""
    from src.admin.servers.app.app import app
    client = TestClient(app)

    test_password = "SecurePassword123!"
    test_totp_secret = pyotp.random_base32()

    monkeypatch.setattr(settings, "ADMIN_PASSWORD_HASH", get_password_hash(test_password))
    monkeypatch.setattr(settings, "ADMIN_TOTP_SECRET", test_totp_secret)
    monkeypatch.setattr(settings, "REQUIRE_2FA", True)

    valid_code = pyotp.TOTP(test_totp_secret).now()

    # Первая авторизация успешна
    res1 = client.post(
        "/login",
        data={"username": "admin", "password": test_password, "otp_code": valid_code}
    )
    assert res1.status_code == 200

    # Вторая попытка с ТЕМ ЖЕ кодом блокируется как повтор
    res2 = client.post(
        "/login",
        data={"username": "admin", "password": test_password, "otp_code": valid_code}
    )
    assert res2.status_code == 401
    assert "already been used" in res2.json().get("detail", "")


def test_2fa_status_and_setup_endpoints(monkeypatch):
    """Проверяет эндпоинты /api/auth/2fa/status и /api/auth/2fa/setup."""
    from src.admin.servers.app.app import app
    client = TestClient(app)

    # 1. Проверяем статус при отключенном 2FA
    monkeypatch.setattr(settings, "ADMIN_TOTP_SECRET", "")
    monkeypatch.setattr(settings, "REQUIRE_2FA", False)
    res_status_off = client.get("/api/auth/2fa/status")
    assert res_status_off.status_code == 200
    assert res_status_off.json()["enabled"] is False

    # 2. Проверяем статус при включенном 2FA
    monkeypatch.setattr(settings, "ADMIN_TOTP_SECRET", "JBSWY3DPEHPK3PXP")
    res_status_on = client.get("/api/auth/2fa/status")
    assert res_status_on.status_code == 200
    assert res_status_on.json()["enabled"] is True

    # 3. Эндпоинт генерации нового секрета требует токен администратора
    res_setup_unauth = client.post("/api/auth/2fa/setup")
    assert res_setup_unauth.status_code == 401

    admin_token = create_access_token({"sub": "admin"}, role="superadmin")
    res_setup_auth = client.post(
        "/api/auth/2fa/setup",
        headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert res_setup_auth.status_code == 200
    assert res_setup_auth.headers.get("cache-control") == "no-store"
    setup_data = res_setup_auth.json()
    assert "secret" in setup_data
    assert "provisioning_uri" in setup_data
    assert "otpauth://totp/" in setup_data["provisioning_uri"]
    assert "qr_svg" in setup_data
    assert "<svg" in setup_data["qr_svg"]
    from src.admin.servers.app.security import get_pending_totp_secret
    assert get_pending_totp_secret("admin", redis_conn=config.redis_client) == setup_data["secret"]

    # 4. GET /api/auth/2fa/setup возвращает данные текущего секрета
    res_setup_get = client.get(
        "/api/auth/2fa/setup",
        headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert res_setup_get.status_code == 200
    get_data = res_setup_get.json()
    assert get_data["secret"] == "JBSWY3DPEHPK3PXP"
    assert "<svg" in get_data["qr_svg"]


def test_2fa_verify_test_endpoint():
    """Проверяет эндпоинт проверки кода при начальной привязке аутентификатора."""
    from src.admin.servers.app.app import app
    client = TestClient(app)
    admin_token = create_access_token({"sub": "admin"}, role="superadmin")

    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    valid_code = totp.now()

    # Корректный код подтверждается
    res_valid = client.post(
        "/api/auth/2fa/verify-test",
        headers={"Authorization": f"Bearer {admin_token}"},
        data={"code": valid_code, "secret": secret}
    )
    assert res_valid.status_code == 200
    assert res_valid.json()["status"] == "ok"

    # Неверный код отклоняется
    res_invalid = client.post(
        "/api/auth/2fa/verify-test",
        headers={"Authorization": f"Bearer {admin_token}"},
        data={"code": "000000", "secret": secret}
    )
    assert res_invalid.status_code == 400
    assert "Invalid verification code" in res_invalid.json()["detail"]


def test_2fa_pair_endpoint_flow(monkeypatch):
    """
    Проверяет сценарий первичной привязки 2FA из десктопного клиента:
    1. Неверный пароль -> 400
    2. Брутфорс защита -> 429
    3. Корректный пароль при первичной настройке -> 200, возвращает QR-код SVG и ключ
    4. Успешный логин -> фиксирует завершение привязки (is_enrolled=True)
    5. Повторная попытка привязки только по паролю без токена восстановления -> 403 Forbidden
    6. Повторная попытка с токеном восстановления -> 200 OK
    """
    from src.admin.servers.app.app import app
    client = TestClient(app)

    # Устанавливаем хэш мастер-пароля
    test_password = "SecureAdminPassword123!"
    monkeypatch.setattr(settings, "ADMIN_PASSWORD_HASH", get_password_hash(test_password))
    monkeypatch.setattr(settings, "ADMIN_TOTP_SECRET", "JBSWY3DPEHPK3PXP")
    monkeypatch.setenv("ADMIN_SETUP_TOKEN", "super-recovery-token-xyz")

    # 1. Запрос с неверным паролем
    res_bad_pwd = client.post(
        "/api/auth/2fa/pair",
        json={"username": "admin", "password": "wrong-password"}
    )
    assert res_bad_pwd.status_code == 400
    assert "Incorrect username or password" in res_bad_pwd.json()["detail"]

    # 2. Первичная привязка с корректным паролем
    res_pair = client.post(
        "/api/auth/2fa/pair",
        json={"username": "admin", "password": test_password}
    )
    assert res_pair.status_code == 200
    pair_data = res_pair.json()
    assert pair_data["status"] == "ok"
    assert pair_data["secret"] == "JBSWY3DPEHPK3PXP"
    assert "otpauth://totp/" in pair_data["provisioning_uri"]
    assert "<svg" in pair_data["qr_svg"]
    assert pair_data["is_enrolled"] is False

    # 3. Проверка статуса 2FA
    res_status = client.get("/api/auth/2fa/status")
    assert res_status.status_code == 200
    assert res_status.json()["enabled"] is True
    assert res_status.json()["enrolled"] is False

    # 4. Первый успешный вход с 2FA кодом
    totp = pyotp.TOTP("JBSWY3DPEHPK3PXP")
    valid_code = totp.now()

    res_login = client.post(
        "/login",
        data={"username": "admin", "password": test_password, "otp_code": valid_code}
    )
    assert res_login.status_code == 200

    # 5. Проверка статуса: теперь enrolled=True
    res_status_after = client.get("/api/auth/2fa/status")
    assert res_status_after.status_code == 200
    assert res_status_after.json()["enrolled"] is True

    # 6. Повторная попытка привязать без токена восстановления отклоняется (403)
    res_pair_again = client.post(
        "/api/auth/2fa/pair",
        json={"username": "admin", "password": test_password}
    )
    assert res_pair_again.status_code == 403
    assert "already enrolled" in res_pair_again.json()["detail"]

    # 7. Повторная попытка с токеном восстановления выполняет ротацию секрета в pending
    res_pair_recovery = client.post(
        "/api/auth/2fa/pair",
        json={
            "username": "admin",
            "password": test_password,
            "setup_token": "super-recovery-token-xyz"
        }
    )
    assert res_pair_recovery.status_code == 200
    assert res_pair_recovery.headers.get("cache-control") == "no-store"
    rotated_secret = res_pair_recovery.json()["secret"]
    assert rotated_secret != "JBSWY3DPEHPK3PXP"
    from src.admin.servers.app.security import get_pending_totp_secret
    assert get_pending_totp_secret("admin", redis_conn=config.redis_client) == rotated_secret


def test_2fa_dynamic_onboarding_clean_instance_flow(monkeypatch):
    """
    Проверяет динамический Onboarding 2FA на чистом экземпляре сервера (без ADMIN_TOTP_SECRET в .env):
    1. На сервере не задан ADMIN_TOTP_SECRET.
    2. Первичный вызов /api/auth/2fa/pair генерирует новый секрет и сохраняет его в pending.
    3. Попытка входа с неверным кодом отклоняется (401 Invalid 2FA TOTP code).
    4. Вход с верным кодом на базе pending-секрета успешен (200 OK) и сохраняет секрет в runtime/settings.
    5. Повторный логин с кодом проходит штатно.
    6. Повторный вызов /pair без токена восстановления отклоняется (403 2FA already enrolled).
    """
    from src.admin.servers.app.app import app
    client = TestClient(app)

    test_password = "SecureAdminPassword456!"
    monkeypatch.setattr(settings, "ADMIN_PASSWORD_HASH", get_password_hash(test_password))
    monkeypatch.setattr(settings, "ADMIN_TOTP_SECRET", "")
    monkeypatch.setattr(settings, "REQUIRE_2FA", False)

    # 1. Запрос на первичную привязку
    res_pair = client.post(
        "/api/auth/2fa/pair",
        json={"username": "admin", "password": test_password}
    )
    assert res_pair.status_code == 200
    pair_data = res_pair.json()
    assert pair_data["status"] == "ok"
    secret = pair_data["secret"]
    assert len(secret) >= 16
    assert "<svg" in pair_data["qr_svg"]
    assert pair_data["is_enrolled"] is False

    # 2. Попытка входа с неверным TOTP кодом
    res_bad_login = client.post(
        "/login",
        data={"username": "admin", "password": test_password, "otp_code": "000000"}
    )
    assert res_bad_login.status_code == 401
    assert "Invalid 2FA TOTP code" in res_bad_login.json()["detail"]

    # 3. Вход с корректным TOTP кодом завершает привязку и авторизует
    totp = pyotp.TOTP(secret)
    valid_code = totp.now()

    res_good_login = client.post(
        "/login",
        data={"username": "admin", "password": test_password, "otp_code": valid_code}
    )
    assert res_good_login.status_code == 200
    assert "access_token" in res_good_login.json()
    assert settings.ADMIN_TOTP_SECRET == secret

    # 4. Проверка статуса 2FA - теперь активно и привязано
    res_status = client.get("/api/auth/2fa/status")
    assert res_status.status_code == 200
    assert res_status.json()["enabled"] is True
    assert res_status.json()["enrolled"] is True

    # 5. Повторный вызов привязки без токена восстановления блокируется (403)
    res_pair_again = client.post(
        "/api/auth/2fa/pair",
        json={"username": "admin", "password": test_password}
    )
    assert res_pair_again.status_code == 403


@pytest.mark.parametrize("username", ["operator", "auditor"])
def test_operator_and_auditor_2fa_recovery_with_setup_token_and_rate_limit(
    monkeypatch: pytest.MonkeyPatch,
    username: str,
) -> None:
    """Проверяет восстановление 2FA для operator/auditor и синхронный in-memory rate limit."""
    from src.admin.servers.app.db import crud

    client = TestClient(app)
    test_password = f"SecPass_{username}_123!"
    monkeypatch.setattr(settings, f"{username.upper()}_PASSWORD_HASH", get_password_hash(test_password))
    monkeypatch.setattr(settings, "REQUIRE_2FA", True)
    monkeypatch.setenv("ADMIN_SETUP_TOKEN", "recovery-setup-token-777")
    monkeypatch.setattr("src.admin.servers.app.security.rate_limit._in_memory_login_failures", {})
    monkeypatch.setattr("src.admin.servers.app.security.rate_limit._in_memory_rate_limits", {})

    stored_settings: dict[str, str] = {}
    old_secret = generate_totp_secret()
    setting_key = f"{username.upper()}_TOTP_SECRET"
    if username == "operator":
        stored_settings[setting_key] = old_secret
    else:
        monkeypatch.setenv(setting_key, old_secret)

    async def _fake_get_setting(_db, key: str):
        return stored_settings.get(key)

    async def _fake_set_setting(_db, key: str, value: str, description: str | None = None):
        stored_settings[key] = value
        return None

    monkeypatch.setattr(crud, "get_system_setting", _fake_get_setting)
    monkeypatch.setattr(crud, "set_system_setting", _fake_set_setting)

    # 1. Статус уже привязан (через БД для operator, через env для auditor)
    status_res = client.get(f"/api/auth/2fa/status?username={username}")
    assert status_res.status_code == 200
    assert status_res.json()["enrolled"] is True

    # 2. Попытка recovery без setup_token отклоняется (403)
    no_tok = client.post(
        "/api/auth/2fa/pair",
        json={"username": username, "password": test_password},
    )
    assert no_tok.status_code == 403

    # 3. Recovery с валидным ADMIN_SETUP_TOKEN генерирует новый pending_secret
    rec_res = client.post(
        "/api/auth/2fa/pair",
        json={
            "username": username,
            "password": test_password,
            "setup_token": "recovery-setup-token-777",
        },
    )
    assert rec_res.status_code == 200
    new_secret = rec_res.json()["secret"]
    assert new_secret != old_secret
    assert rec_res.json()["is_enrolled"] is True

    # 4. Вход с кодом нового pending_secret успешен и перезаписывает сохранённый секрет
    login_ok = client.post(
        "/login",
        data={
            "username": username,
            "password": test_password,
            "otp_code": pyotp.TOTP(new_secret).now(),
        },
    )
    assert login_ok.status_code == 200, login_ok.text
    assert stored_settings[setting_key] == new_secret

    # 5. Старый секрет больше не проходит проверку (в т.ч. перекрыт env у auditor)
    old_login = client.post(
        "/login",
        data={
            "username": username,
            "password": test_password,
            "otp_code": pyotp.TOTP(old_secret).now(),
        },
    )
    assert old_login.status_code == 401

    # 6. При недоступном Redis 5 ошибочных попыток в /pair блокируют и /pair, и /login (in-memory fallback)
    monkeypatch.setattr(config, "redis_client", None)
    for _ in range(5):
        bad = client.post(
            "/api/auth/2fa/pair",
            json={"username": username, "password": "wrong-password"},
        )
        assert bad.status_code == 400
    blocked_pair = client.post(
        "/api/auth/2fa/pair",
        json={"username": username, "password": test_password, "setup_token": "recovery-setup-token-777"},
    )
    assert blocked_pair.status_code == 429
    blocked_login = client.post(
        "/login",
        data={"username": username, "password": test_password, "otp_code": "123456"},
    )
    assert blocked_login.status_code == 429


@pytest.mark.anyio
async def test_check_totp_enrolled_admin_filters_by_actor(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет, что check_totp_enrolled для admin учитывает только записи AuditLog с actor=='admin'."""
    from src.admin.servers.app.routers.two_factor import check_totp_enrolled

    captured_sql: list[str] = []

    class _FakeDb:
        async def execute(self, statement):
            captured_sql.append(str(statement.compile(compile_kwargs={"literal_binds": True})))

            class _Res:
                def scalar_one_or_none(self):
                    return None

                def scalars(self):
                    return self

                def first(self):
                    return None

            return _Res()

    monkeypatch.setattr(config, "redis_client", None)
    enrolled = await check_totp_enrolled(_FakeDb(), username="admin")
    assert enrolled is False
    assert any("audit_logs.actor = 'admin'" in sql for sql in captured_sql)


def test_admin_login_prefers_db_totp_secret_over_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет, что сохранённый в БД секрет ADMIN_TOTP_SECRET имеет приоритет над значением из .env."""
    from src.admin.servers.app.db import crud

    client = TestClient(app)
    test_password = "AdminPriorityPassword123!"
    env_secret = generate_totp_secret()
    db_secret = generate_totp_secret()

    monkeypatch.setattr(settings, "ADMIN_PASSWORD_HASH", get_password_hash(test_password))
    monkeypatch.setattr(settings, "ADMIN_TOTP_SECRET", env_secret)
    monkeypatch.setattr(settings, "REQUIRE_2FA", True)

    async def _fake_get_setting(_db, key: str):
        return db_secret if key == "ADMIN_TOTP_SECRET" else None

    monkeypatch.setattr(crud, "get_system_setting", _fake_get_setting)

    # Старый код из .env должен отклоняться, если в БД сохранён новый секрет.
    res_old = client.post(
        "/login",
        data={"username": "admin", "password": test_password, "otp_code": pyotp.TOTP(env_secret).now()},
    )
    assert res_old.status_code == 401

    # Код от секрета из БД должен проходить успешно.
    res_db = client.post(
        "/login",
        data={"username": "admin", "password": test_password, "otp_code": pyotp.TOTP(db_secret).now()},
    )
    assert res_db.status_code == 200



