"""
Модульные и интеграционные тесты для проверки ротации токенов (RTR) и контроля TTL:
- Короткий срок жизни access-токена (15 минут);
- Долгоживущий refresh-токен (7 дней);
- Запрет использования refresh-токена в качестве access-токена;
- Одноразовость refresh-токенов и детекция повторного использования (Reuse Detection);
- Эндпоинты /api/auth/refresh и /api/auth/logout с отзывом обоих токенов.
"""

import pytest

from fastapi import HTTPException
from fastapi.testclient import TestClient

from src.admin.servers.app.security import config
from src.admin.servers.app.security import (
    settings,
    create_access_token,
    create_refresh_token,
    decode_access_token,
    verify_and_rotate_refresh_token,
    get_current_admin,
)


class InMemoryRedisMock:
    """Имитатор Redis для тестирования черного списка и ротации токенов в памяти."""
    def __init__(self):
        self.store = {}

    def exists(self, key: str) -> bool:
        return key in self.store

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


class MockAuditSession:
    """Имитатор асинхронной сессии БД для изолированного аудита."""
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
def setup_mock_db():
    from src.admin.servers.app.app import app
    from src.admin.servers.app.db.database import get_db
    mock_session = MockAuditSession()
    app.dependency_overrides[get_db] = lambda: mock_session
    yield mock_session
    app.dependency_overrides.pop(get_db, None)


@pytest.fixture(autouse=True)
def setup_mock_redis(monkeypatch: pytest.MonkeyPatch) -> InMemoryRedisMock:
    """Изолирует хранилище Redis для каждого теста."""
    mock_redis = InMemoryRedisMock()
    monkeypatch.setattr(config, "redis_blacklist", mock_redis)
    monkeypatch.setattr(config, "redis_client", mock_redis)
    return mock_redis


def test_access_token_short_lifespan_and_claims():
    """Проверяет короткий срок действия access-токена (15 минут) и наличие type=access."""
    token = create_access_token({"sub": "admin"}, role="superadmin")
    payload = decode_access_token(token)

    assert payload.get("sub") == "admin"
    assert payload.get("type") == "access"
    assert "jti" in payload
    assert "iat" in payload
    assert "exp" in payload

    ttl_seconds = payload["exp"] - payload["iat"]
    expected_seconds = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    assert abs(ttl_seconds - expected_seconds) <= 5
    assert ttl_seconds <= 15 * 60 + 5


def test_refresh_token_lifespan_and_claims():
    """Проверяет срок действия refresh-токена (7 дней) и наличие type=refresh."""
    refresh_token = create_refresh_token({"sub": "admin"}, role="superadmin")
    payload = decode_access_token(refresh_token)

    assert payload.get("sub") == "admin"
    assert payload.get("type") == "refresh"
    assert "jti" in payload

    ttl_seconds = payload["exp"] - payload["iat"]
    expected_seconds = settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
    assert abs(ttl_seconds - expected_seconds) <= 5


@pytest.mark.anyio
async def test_refresh_token_cannot_be_used_as_access_token():
    """Проверяет запрет использования refresh-токена для доступа к API (get_current_admin)."""
    refresh_token = create_refresh_token({"sub": "admin"}, role="superadmin")

    with pytest.raises(HTTPException) as exc_info:
        await get_current_admin(refresh_token)
    assert exc_info.value.status_code == 401


def test_refresh_token_rotation_and_invalidation(setup_mock_redis):
    """Проверяет успешную ротацию токена и инвалидацию старого refresh-токена."""
    old_refresh = create_refresh_token({"sub": "admin"}, role="superadmin")
    old_payload = decode_access_token(old_refresh)
    old_jti = old_payload["jti"]

    new_access, new_refresh = verify_and_rotate_refresh_token(old_refresh)

    assert new_access != old_refresh
    assert new_refresh != old_refresh
    assert decode_access_token(new_access)["type"] == "access"
    assert decode_access_token(new_refresh)["type"] == "refresh"

    # Старый токен должен оказаться в черном списке по jti без хранения сырого JWT.
    assert setup_mock_redis.exists(f"blacklist:{old_jti}")
    assert not setup_mock_redis.exists(f"blacklist:{old_refresh}")


def test_refresh_token_reuse_detection_blocked(setup_mock_redis):
    """Проверяет блокировку повторного использования одного и того же refresh-токена (Reuse Detection)."""
    refresh_token = create_refresh_token({"sub": "admin"}, role="superadmin")

    # Первая ротация — успешна
    verify_and_rotate_refresh_token(refresh_token)

    # Вторая попытка с тем же refresh-токеном — должна быть заблокирована с 401
    with pytest.raises(HTTPException) as exc_info:
        verify_and_rotate_refresh_token(refresh_token)
    assert exc_info.value.status_code == 401
    assert "already used or revoked" in exc_info.value.detail


def test_api_auth_refresh_endpoint(setup_mock_redis, setup_mock_db, monkeypatch):
    """Интеграционный тест FastAPI эндпоинта /api/auth/refresh."""
    from src.admin.servers.app.app import app
    client = TestClient(app)

    # 1. Создаем начальный refresh токен для operator
    initial_refresh = create_refresh_token({"sub": "operator"}, role="operator")

    # 2. Вызываем /api/auth/refresh
    response = client.post("/api/auth/refresh", json={"refresh_token": initial_refresh})
    assert response.status_code == 200
    assert response.headers.get("cache-control") == "no-store"
    data = response.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"
    assert data["expires_in"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    assert data["role"] == "operator"
    assert any(
        getattr(entry, "action", None) == "AUTH_TOKEN_REFRESH" and getattr(entry, "actor", None) == "operator"
        for entry in setup_mock_db.logs
    )

    # 3. Повторный вызов со старым токеном должен вернуть 401 Unauthorized
    reuse_response = client.post("/api/auth/refresh", json={"refresh_token": initial_refresh})
    assert reuse_response.status_code == 401


def test_api_auth_logout_revokes_both_tokens(setup_mock_redis):
    """Интеграционный тест /api/auth/logout с отзывом access и refresh токенов без сырого JWT."""
    from src.admin.servers.app.app import app
    client = TestClient(app)

    access_token = create_access_token({"sub": "admin"}, role="superadmin")
    refresh_token = create_refresh_token({"sub": "admin"}, role="superadmin")
    access_jti = decode_access_token(access_token)["jti"]
    refresh_jti = decode_access_token(refresh_token)["jti"]

    logout_res = client.post(
        "/api/auth/logout",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"refresh_token": refresh_token}
    )
    assert logout_res.status_code == 200
    assert logout_res.headers.get("cache-control") == "no-store"

    # Проверяем наличие обоих по jti и отсутствие сырых JWT в ключах Redis.
    assert setup_mock_redis.exists(f"blacklist:{access_jti}")
    assert setup_mock_redis.exists(f"blacklist:{refresh_jti}")
    assert not setup_mock_redis.exists(f"blacklist:{access_token}")
    assert not setup_mock_redis.exists(f"blacklist:{refresh_token}")


def test_api_auth_logout_rejects_invalid_or_foreign_refresh_token_before_redis_write(setup_mock_redis):
    """Проверяет отклонение битого, чужого или не-refresh токена в /logout до записи в Redis."""
    from src.admin.servers.app.app import app
    client = TestClient(app)

    admin_access = create_access_token({"sub": "admin"}, role="superadmin")
    admin_access_jti = decode_access_token(admin_access)["jti"]
    foreign_refresh = create_refresh_token({"sub": "operator"}, role="operator")
    foreign_jti = decode_access_token(foreign_refresh)["jti"]

    # 1. Битый JWT -> 400, access_token не записан в Redis.
    bad_jwt = client.post(
        "/api/auth/logout",
        headers={"Authorization": f"Bearer {admin_access}"},
        json={"refresh_token": "not-a-valid-jwt"},
    )
    assert bad_jwt.status_code == 400
    assert not setup_mock_redis.exists(f"blacklist:{admin_access_jti}")

    # 2. Access-токен вместо refresh -> 400, ничего не записано.
    wrong_type = client.post(
        "/api/auth/logout",
        headers={"Authorization": f"Bearer {admin_access}"},
        json={"refresh_token": admin_access},
    )
    assert wrong_type.status_code == 400
    assert not setup_mock_redis.exists(f"blacklist:{admin_access_jti}")

    # 3. Чужой refresh-токен (sub != current_admin.username) -> 400, ничего не записано.
    foreign = client.post(
        "/api/auth/logout",
        headers={"Authorization": f"Bearer {admin_access}"},
        json={"refresh_token": foreign_refresh},
    )
    assert foreign.status_code == 400
    assert not setup_mock_redis.exists(f"blacklist:{admin_access_jti}")
    assert not setup_mock_redis.exists(f"blacklist:{foreign_jti}")
