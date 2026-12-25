"""
Тесты для ролевой модели доступа (RBAC / Role-Based Access Control).
Проверяют принцип наименьших привилегий (Least Privilege), генерацию токенов
с ролями и разрешениями, обратную совместимость CurrentUser,
FastAPI-зависимость require_permission,
а также разграничение прав на эндпоинтах для superadmin, operator и auditor.
"""

import os
import pytest
from fastapi import HTTPException, status
from fastapi.testclient import TestClient

os.environ["POSTGRES_PASSWORD"] = "test_postgres_secret"

from src.admin.servers.app import security
from src.admin.servers.app.security import config
from src.admin.servers.app.security.rbac import (
    CurrentUser,
    Permission,
    Role,
    get_permissions_for_role,
)
from src.admin.servers.app.security import (
    create_access_token,
    create_refresh_token,
    decode_access_token,
    require_permission,
    rotate_refresh_token,
)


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


# --- 1. ТЕСТЫ СТРУКТУРЫ RBAC И КЛАССА CurrentUser ---

def test_role_and_permission_definitions():
    """Проверяет корректность определения ролей и матрицы разрешений."""
    assert Role.SUPERADMIN.value == "superadmin"
    assert Role.OPERATOR.value == "operator"
    assert Role.AUDITOR.value == "auditor"

    superadmin_perms = get_permissions_for_role(Role.SUPERADMIN)
    operator_perms = get_permissions_for_role(Role.OPERATOR)
    auditor_perms = get_permissions_for_role(Role.AUDITOR)

    # Superadmin обладает всеми разрешениями
    assert len(superadmin_perms) == len(Permission)
    assert Permission.SECURITY_MANAGE in superadmin_perms
    assert Permission.AUDIT_VERIFY in superadmin_perms

    # Operator имеет доступ к документам и заявкам, но не имеет прав на отзыв ключей, блокировку и аудит
    assert Permission.DOCUMENTS_READ in operator_perms
    assert Permission.DOCUMENTS_WRITE in operator_perms
    assert Permission.DOCUMENTS_DELETE in operator_perms
    assert Permission.REQUESTS_MANAGE in operator_perms
    assert Permission.AUDIT_READ not in operator_perms
    assert Permission.SECURITY_MANAGE not in operator_perms

    # Auditor имеет Read-Only доступ и право верификации аудита
    assert Permission.DOCUMENTS_READ in auditor_perms
    assert Permission.REQUESTS_READ in auditor_perms
    assert Permission.AUDIT_READ in auditor_perms
    assert Permission.AUDIT_VERIFY in auditor_perms
    assert Permission.DOCUMENTS_WRITE not in auditor_perms
    assert Permission.DOCUMENTS_DELETE not in auditor_perms


def test_current_user_compatibility():
    """Проверяет обратную совместимость CurrentUser со строковым типом."""
    user = CurrentUser(username="admin", role=Role.SUPERADMIN)

    # 100% совместимость с str
    assert isinstance(user, str)
    assert user == "admin"
    assert user.username == "admin"
    assert f"User: {user}" == "User: admin"

    # Методы проверки прав
    assert user.role is Role.SUPERADMIN
    assert user.has_permission(Permission.DOCUMENTS_READ)
    assert user.has_permission("documents:read")
    assert not user.has_permission("nonexistent:perm")


def test_current_user_requires_explicit_role():
    """Не создаёт пользователя без роли и не повышает неизвестную роль до SUPERADMIN."""
    with pytest.raises(TypeError):
        CurrentUser("admin")

    with pytest.raises(ValueError):
        CurrentUser("admin", role=None)

    with pytest.raises(ValueError):
        CurrentUser("admin", role="root")

    operator = CurrentUser("operator", role="operator")
    assert operator.role == Role.OPERATOR
    assert operator.role != Role.SUPERADMIN


# --- 2. ТЕСТЫ JWT-ТОКЕНОВ С ПОДДЕРЖКОЙ RBAC ---

def test_create_access_token_with_roles():
    """Проверяет генерацию и декодирование JWT токенов для разных ролей."""
    # 1. Superadmin передаётся явно: конструктор больше не подставляет роль сам.
    admin_token = create_access_token({"sub": "admin"}, role=Role.SUPERADMIN)
    payload_admin = decode_access_token(admin_token)
    assert payload_admin["role"] == "superadmin"
    assert "security:manage" in payload_admin["permissions"]
    assert "monitoring:read" in payload_admin["permissions"]

    # 2. Operator
    op_token = create_access_token({"sub": "operator"}, role=Role.OPERATOR)
    payload_op = decode_access_token(op_token)
    assert payload_op["role"] == "operator"
    assert "documents:write" in payload_op["permissions"]
    assert "security:manage" not in payload_op["permissions"]
    assert "audit:read" not in payload_op["permissions"]

    # 3. Auditor
    aud_token = create_access_token({"sub": "auditor"}, role=Role.AUDITOR)
    payload_aud = decode_access_token(aud_token)
    assert payload_aud["role"] == "auditor"
    assert "audit:read" in payload_aud["permissions"]
    assert "audit:verify" in payload_aud["permissions"]
    assert "documents:write" not in payload_aud["permissions"]


def test_token_constructors_reject_empty_and_unknown_role():
    """Пустая или неизвестная роль не становится SUPERADMIN и поднимает ValueError."""
    with pytest.raises(ValueError):
        create_access_token({"sub": "admin"})
    with pytest.raises(ValueError):
        create_access_token({"sub": "admin"}, role="")
    with pytest.raises(ValueError):
        create_access_token({"sub": "admin"}, role="   ")
    with pytest.raises(ValueError):
        create_access_token({"sub": "admin"}, role="root")
    with pytest.raises(ValueError):
        create_access_token({"sub": "admin", "role": "root"})
    with pytest.raises(ValueError):
        create_refresh_token({"sub": "admin"})
    with pytest.raises(ValueError):
        create_refresh_token({"sub": "admin"}, role="owner")

    payload_token = create_access_token({"sub": "auditor", "role": "auditor"})
    assert decode_access_token(payload_token)["role"] == Role.AUDITOR.value
    explicit = create_access_token(
        {"sub": "operator", "role": "auditor"},
        role=Role.OPERATOR,
    )
    assert decode_access_token(explicit)["role"] == Role.OPERATOR.value


def test_login_mapping_keeps_admin_as_superadmin():
    """Логин по-прежнему явно сопоставляет учётную запись admin с SUPERADMIN."""
    from src.admin.servers.app.routers.auth import USER_ROLE_MAPPING

    assert USER_ROLE_MAPPING["admin"] is Role.SUPERADMIN


def test_refresh_token_rotation_preserves_role():
    """Проверяет сохранение роли пользователя при ротации refresh-токена (RTR)."""
    op_refresh = create_refresh_token({"sub": "operator"}, role=Role.OPERATOR)
    new_acc, new_ref, username, role = rotate_refresh_token(op_refresh)
    assert username == "operator"
    assert role == "operator"

    acc_payload = decode_access_token(new_acc)
    ref_payload = decode_access_token(new_ref)
    assert acc_payload["role"] == "operator"
    assert ref_payload["role"] == "operator"
    assert "documents:write" in acc_payload["permissions"]
    assert "security:manage" not in acc_payload["permissions"]


# --- 3. ТЕСТЫ FASTAPI-ЗАВИСИМОСТИ require_permission ---


@pytest.mark.anyio
async def test_require_permission_dependency():
    """Проверяет логику проверки гранулярных разрешений require_permission."""
    op_user = CurrentUser("operator", role=Role.OPERATOR)
    aud_user = CurrentUser("auditor", role=Role.AUDITOR)

    # Оператор имеет documents:write
    write_checker = require_permission(Permission.DOCUMENTS_WRITE)
    assert await write_checker(op_user) == op_user

    # Аудитор НЕ имеет documents:write -> 403 Forbidden
    with pytest.raises(HTTPException) as exc_info1:
        await write_checker(aud_user)
    assert exc_info1.value.status_code == status.HTTP_403_FORBIDDEN
    assert "documents:write" in exc_info1.value.detail

    # Аудитор имеет audit:read
    audit_checker = require_permission(Permission.AUDIT_READ)
    assert await audit_checker(aud_user) == aud_user

    # Оператор НЕ имеет audit:read -> 403 Forbidden
    with pytest.raises(HTTPException) as exc_info2:
        await audit_checker(op_user)
    assert exc_info2.value.status_code == status.HTTP_403_FORBIDDEN
    assert "audit:read" in exc_info2.value.detail

    # Неизвестное разрешение должно вызывать ValueError (fail-fast).
    with pytest.raises(ValueError):
        require_permission("nonexistent:permission")


# --- 4. ИНТЕГРАЦИОННЫЕ ТЕСТЫ API С РАЗЛИЧНЫМИ РОЛЯМИ ---

def test_api_auth_me_endpoint():
    """Проверяет эндпоинт GET /api/auth/me для текущего авторизованного пользователя."""
    from src.admin.servers.app.app import app
    client = TestClient(app)

    # Тестируем для оператора
    op_token = create_access_token({"sub": "operator"}, role=Role.OPERATOR)
    headers = {"Authorization": f"Bearer {op_token}"}
    resp = client.get("/api/auth/me", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["username"] == "operator"
    assert data["role"] == "operator"
    assert "documents:write" in data["permissions"]
    assert "security:manage" not in data["permissions"]


def test_api_auth_roles_endpoint():
    """Проверяет эндпоинт GET /api/auth/roles с полной матрицей ролей."""
    from src.admin.servers.app.app import app
    client = TestClient(app)

    admin_token = create_access_token({"sub": "admin"}, role=Role.SUPERADMIN)
    headers = {"Authorization": f"Bearer {admin_token}"}
    resp = client.get("/api/auth/roles", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    role_names = [r["role"] for r in data["roles"]]
    assert "superadmin" in role_names
    assert "operator" in role_names
    assert "auditor" in role_names
    assert len(data["all_permissions"]) == len(Permission)


def test_operator_access_restrictions():
    """Проверяет, что оператор имеет доступ к своим операциям, но заблокирован на аудите и изменении настроек безопасности."""
    from src.admin.servers.app.app import app
    client = TestClient(app)

    op_token = create_access_token({"sub": "operator"}, role=Role.OPERATOR)
    headers = {"Authorization": f"Bearer {op_token}"}

    # 1. Запрет на доступ к журналу аудита (audit:read) -> 403
    resp_audit = client.get("/api/audit/logs", headers=headers)
    assert resp_audit.status_code == 403
    assert "audit:read" in resp_audit.json()["detail"]

    # 2. Запрет на верификацию аудита (audit:verify) -> 403
    resp_verify = client.get("/api/audit/verify", headers=headers)
    assert resp_verify.status_code == 403
    assert "audit:verify" in resp_verify.json()["detail"]

    # 4. Запрет на настройку 2FA (security:manage) -> 403
    resp_2fa = client.get("/api/auth/2fa/setup", headers=headers)
    assert resp_2fa.status_code == 403
    assert "security:manage" in resp_2fa.json()["detail"]


def test_auditor_access_restrictions():
    """Проверяет, что аудитор имеет Read-Only доступ, но заблокирован на мутациях документов и заявок."""
    from src.admin.servers.app.app import app
    client = TestClient(app)

    aud_token = create_access_token({"sub": "auditor"}, role=Role.AUDITOR)
    headers = {"Authorization": f"Bearer {aud_token}"}

    # 1. Запрет на операцию с документами (documents:write) -> 403
    resp_upload = client.put("/api/documents/processing-limit", json={"limit": 2}, headers=headers)
    assert resp_upload.status_code == 403
    assert "documents:write" in resp_upload.json()["detail"]

    # 2. Запрет на одобрение заявок (requests:manage) -> 403
    resp_approve = client.post("/api/agent-requests/approve", json={"request_ids": [1]}, headers=headers)
    assert resp_approve.status_code == 403
    assert "requests:manage" in resp_approve.json()["detail"]


def test_login_always_issues_superadmin_role(monkeypatch):
    """Проверяет выпуск токенов строго с ролью superadmin и невозможность подмены роли через заголовок X-Role."""
    from src.admin.servers.app.app import app, settings
    client = TestClient(app)

    monkeypatch.setattr(settings, "ADMIN_PASSWORD_HASH", security.get_password_hash("SecretPassword123!"))
    monkeypatch.setattr(settings, "REQUIRE_2FA", False)
    monkeypatch.setattr(settings, "ADMIN_TOTP_SECRET", "")

    # Попытка передать X-Role: operator не должна влиять на роль
    resp = client.post(
        "/login",
        data={"username": "admin", "password": "SecretPassword123!"},
        headers={"X-Role": "operator"}
    )
    assert resp.status_code == 200
    token_data = resp.json()
    payload = decode_access_token(token_data["access_token"])
    assert payload["role"] == "superadmin"
    assert "documents:write" in payload["permissions"]
    assert "security:manage" in payload["permissions"]
    assert "monitoring:read" in payload["permissions"]


def test_certificates_revoke_rbac_audit_and_redis_fail_closed(setup_mock_db, monkeypatch):
    """Проверяет RBAC, аудит CERT_REVOKED и fail-closed 503 для POST /api/certificates/revoke."""
    from src.admin.servers.app.app import app

    client = TestClient(app)
    payload = {"serial": "123456789", "fingerprint": "ab" * 32, "reason": "key_compromise"}

    # 1. Оператор и аудитор не имеют права security:manage -> 403 Forbidden.
    for role, username in ((Role.OPERATOR, "operator"), (Role.AUDITOR, "auditor")):
        token = create_access_token({"sub": username}, role=role)
        resp = client.post(
            "/api/certificates/revoke",
            json=payload,
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 403
        assert "security:manage" in resp.json()["detail"]

    # 2. Суперадминистратор успешно отзывает сертификат, событие CERT_REVOKED фиксируется в аудите.
    admin_token = create_access_token({"sub": "admin"}, role=Role.SUPERADMIN)
    resp_ok = client.post(
        "/api/certificates/revoke",
        json=payload,
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert resp_ok.status_code == 200
    assert resp_ok.json() == {"status": "success", "serial": "123456789"}
    cert_events = [entry for entry in setup_mock_db.logs if entry.action == "CERT_REVOKED"]
    assert len(cert_events) == 1
    assert cert_events[0].resource == "certificate:123456789"
    assert cert_events[0].status == "WARNING"

    # 3. При сбое Redis в строгом режиме маршрут отказывает fail-closed с HTTP 503.
    class _BrokenRedis:
        def setex(self, *_args, **_kwargs):
            raise ConnectionError("redis unavailable")

        def publish(self, *_args, **_kwargs):
            return 0

    monkeypatch.setenv("STRICT_SECURITY", "true")
    monkeypatch.setattr(config, "redis_client", _BrokenRedis())
    resp_broken = client.post(
        "/api/certificates/revoke",
        json={"serial": "987654321", "reason": "superseded"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert resp_broken.status_code == 503

    monkeypatch.setattr(config, "redis_client", None)
    monkeypatch.setattr(config, "redis_blacklist", None)
    resp_missing = client.post(
        "/api/certificates/revoke",
        json={"serial": "987654322", "reason": "superseded"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert resp_missing.status_code == 503
