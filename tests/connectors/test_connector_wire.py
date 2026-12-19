"""Проверяет динамический каталог, разрешение подключения и необратимость допуска к записи."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from scripts.security.build_knowledge_catalog import declarations
from src.agent_runtime.tools.connectors.runtime import DynamicRuntime
from src.agent_runtime.tools.connectors.gateway import ExternalDenied, ExternalGateway, ExternalUncertain
from src.agent_runtime.privacy import PrivacyEngine, PrivacyPrincipal, PrivacyScope
from src.common.wire.connector import (
    MAX_WIRE_BYTES,
    DeclaredTool,
    WireRequest,
    canonical_json,
    decode_json,
    validate_payload,
    verify_catalog,
    verify_request,
)


def _body(revision: int = 1, *, kind: str = "api") -> dict:
    """Создаёт каталог синтетического провайдера без зависимостей от учебного API."""
    return {
        "protocol": 1,
        "revision": revision,
        "kind": kind,
        "expires_at": int(time.time()) + 60,
        "tools": [{
            "tool_id": "other.plan",
            "domain": "invest",
            "version": revision,
            "description": "Изменить расписание",
            "effect": "write",
            "owners": ["alice"],
            "provider_id": "other",
            "connection_id": "acc-1",
            "supports_status": True,
            "supports_cancel": True,
            "input_schema": {
                "type": "object", "additionalProperties": False, "required": ["day"],
                "properties": {"day": {"type": "integer", "minimum": 1, "maximum": 28}},
            },
            "output_schema": {
                "type": "object", "additionalProperties": False, "required": ["ok"],
                "properties": {"ok": {"type": "boolean"}},
            },
        }],
    }


def _signed(signer: Ed25519PrivateKey, body: dict) -> bytes:
    """Подписывает точное тело снимка одноразовым тестовым ключом."""
    signature = base64.b64encode(signer.sign(canonical_json(body))).decode()
    return canonical_json({"signature": signature, "catalog": body})


def _key(signer: Ed25519PrivateKey) -> str:
    """Экспортирует только открытую часть тестового ключа."""
    return base64.b64encode(signer.public_key().public_bytes_raw()).decode()


def test_authorities_must_use_distinct_keys(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Не даёт издателю запросов подписывать каталог тем же ключом."""
    issuer = _key(Ed25519PrivateKey.generate())
    monkeypatch.setenv("AGENT_RUNTIME_ISSUER_KEY", issuer)
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_KEY", issuer)
    monkeypatch.setenv("TEST_RUNTIME_STATE", str(tmp_path / "state.db"))
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_DIR", str(tmp_path))
    with pytest.raises(ValueError, match="разные ключи"):
        ExternalGateway.from_env()
    monkeypatch.setenv("AGENT_RUNTIME_CONNECTOR_KEY", _key(Ed25519PrivateKey.generate()))
    assert ExternalGateway.from_env() is not None


@pytest.mark.parametrize("invalid", [
    b'{"a":0,"a":1}', b'{"a":NaN}', b'{"a":0.1}', br'{"a":"\ud800"}',
    b'{"a":1}' + b' ' * MAX_WIRE_BYTES,
])
def test_malformed_connector_frames(invalid: bytes) -> None:
    """Исключает неоднозначность подписи и данных ещё до проверки схемы."""
    with pytest.raises(ValueError):
        decode_json(invalid)


def test_authority_and_catalog_validation() -> None:
    """Проверяет подпись, канал, давность снимка и неоднозначность имени."""
    signer = Ed25519PrivateKey.generate()
    raw = _signed(signer, _body())
    key = _key(signer)
    assert verify_catalog(raw, "api", key).catalog.revision == 1
    dup = _body()
    dup["tools"] *= 2
    for payload, kind, public in (
        (raw, "api", _key(Ed25519PrivateKey.generate())),
        (raw, "mcp", key),
        (raw.replace(b"alice", b"bob"), "api", key),
        (_signed(signer, dict(_body(), expires_at=1)), "api", key),
        (_signed(signer, dup), "api", key),
    ):
        with pytest.raises(ValueError):
            verify_catalog(payload, kind, public)


def test_signed_knowledge_catalog() -> None:
    """Проверяет привязку назначения, схем, прав и владельца независимо от имени инструмента."""
    signer = Ed25519PrivateKey.generate()
    tools = declarations("alice")
    assert len(tools) == 6
    read = next(tool for tool in tools if tool["knowledge_action"] == "rag_read")
    read["tool_id"] = "replacement.read"
    snapshot = verify_catalog(_signed(signer, dict(_body(), tools=tools)), "api", _key(signer))
    call = WireRequest(
        tool_id=read["tool_id"], client_id="alice", provider_id="rag", connection_id="rag",
        digest=snapshot.digest, operation_id="read1", arguments={"document_id": "1", "version": "v2"},
        confirmed=False,
    )
    assert verify_request(snapshot, call, "execute").knowledge_action == "rag_read"
    for update in ({"confirmed": True}, {"client_id": "bob"}, {"arguments": {"offset": 5}},
                   {"arguments": dict(call.arguments, source_url="https://example.org")}):
        with pytest.raises(ValueError):
            verify_request(snapshot, call.model_copy(update=update), "execute")
    for update in ({"domain": "bank"}, {"knowledge_action": None}, {"effect": "write", "supports_status": True},
                   {"knowledge_action": "web_search"}, {"output_schema": _body()["tools"][0]["output_schema"]}):
        with pytest.raises(ValueError):
            DeclaredTool.model_validate(dict(read, **update))


def test_closed_schema_and_runtime_policy() -> None:
    """Не допускает произвольный код, переопределение контекста и действие без сверки."""
    spec = _body()["tools"][0]
    schema = spec["input_schema"]
    for change in (
        {"input_schema": dict(schema, additionalProperties=True)},
        {"input_schema": dict(schema, **{"$ref": "https://invalid.test/"})},
        {"input_schema": dict(schema, properties={**schema["properties"], "client_id": {"type": "string"}})},
        {"domain": "analytics"},
        {"disclose": {"day": "auth_secret"}},
        {"supports_status": False},
    ):
        with pytest.raises(ValueError):
            DeclaredTool.model_validate(dict(spec, **change))
    for invalid in ({"day": True}, {"day": 29}, {"day": "1"}, {}, {"day": 3, "override": True}):
        with pytest.raises(ValueError):
            validate_payload(schema, invalid)
    validate_payload(schema, {"day": 28})


class GatewayFixture(ExternalGateway):
    """Подменяет только доставку байтов. Проверка контракта и PostgreSQL остаются штатными."""

    def __init__(self, root: Path, signer: Ed25519PrivateKey, *, writes: bool = True) -> None:
        """Устанавливает начальную конфигурацию и журнал отправленных команд."""
        super().__init__(key=_key(signer), directory=root, state=str(root / "state.db"), writes=writes)
        self.catalogs = {"api": _signed(signer, _body())}
        self.calls: list[str] = []
        self.outcome = "normal"

    def _exchange(self, kind: str, method: str, body: bytes | None = None) -> bytes:
        """Моделирует недоступность каналов и ошибочные ответы."""
        if body is None:
            if kind not in self.catalogs:
                raise FileNotFoundError
            return self.catalogs[kind]
        self.calls.append(method)
        operation = decode_json(body)["operation_id"]
        if self.outcome == "timeout":
            raise TimeoutError
        return canonical_json({
            "operation_id": "wrong" if self.outcome == "wrong" else operation,
            "status": "succeeded",
            "data": {"ok": 1 if self.outcome == "malformed" else True},
        })


def test_dynamic_pinning_and_persistent_rollback_prevention(tmp_path: Path) -> None:
    """Перечитывает разрешения перед отправкой, включая отзыв и воспроизведение после рестарта."""
    signer = Ed25519PrivateKey.generate()
    readonly = GatewayFixture(tmp_path, signer, writes=False)
    assert not readonly.available("alice")
    api = GatewayFixture(tmp_path, signer)
    # Ревизия должна остаться побайтно той же даже при смене секунды в expires_at.
    api.catalogs["api"] = readonly.catalogs["api"]
    tool = api.available("alice")["other.plan"]
    assert not api.available("bob")
    api.catalogs["mcp"] = _signed(signer, _body(kind="mcp"))
    assert not api.available("alice")
    del api.catalogs["mcp"]
    params = {"tool": tool, "client_id": "alice", "arguments": {"day": 1}, "operation_id": "id"}
    with pytest.raises(ExternalDenied):
        api.call(**params)
    api.catalogs["api"] = _signed(signer, _body(2))
    with pytest.raises(ExternalDenied):
        api.call(**params, confirmed=True)
    assert api.available("alice")["other.plan"].version == 2
    api.catalogs["api"] = _signed(signer, dict(_body(3), tools=[]))
    assert not api.available("alice")
    restarted = GatewayFixture(tmp_path, signer)
    assert not restarted.available("alice")
    restarted.catalogs["api"] = _signed(signer, _body(3))
    assert not restarted.available("alice")
    assert not api.calls and not restarted.calls


@pytest.mark.parametrize("change", ["offline", "disabled", "replacement", "owner", "remove"])
def test_no_write_after_catalog_change(tmp_path: Path, change: str) -> None:
    """Отклоняет старое решение без отправки после смены полномочий, версии или отключения."""
    signer = Ed25519PrivateKey.generate()
    gateway = GatewayFixture(tmp_path, signer)
    tool = gateway.available("alice")["other.plan"]
    replacement = _body(2)
    if change == "disabled":
        replacement["tools"][0]["enabled"] = False
    elif change == "owner":
        replacement["tools"][0]["owners"] = ["bob"]
    elif change == "remove":
        replacement["tools"] = []
    if change == "offline":
        gateway.catalogs.clear()
    else:
        gateway.catalogs["api"] = _signed(signer, replacement)
    with pytest.raises(ExternalDenied):
        gateway.call(tool, client_id="alice", arguments={"day": 1}, operation_id="op", confirmed=True)
    assert not gateway.calls


@pytest.mark.parametrize("outcome", ["timeout", "wrong", "malformed"])
def test_write_requires_status_after_ambiguous_delivery(tmp_path: Path, outcome: str) -> None:
    """Не повторяет спорную отправку и не позволяет отменить чужую операцию."""
    gateway = GatewayFixture(tmp_path, Ed25519PrivateKey.generate())
    tool = gateway.available("alice")["other.plan"]
    gateway.outcome = outcome
    for _ in range(2):
        with pytest.raises(ExternalUncertain):
            gateway.call(tool, client_id="alice", arguments={"day": 1}, operation_id="op", confirmed=True)
    gateway.outcome = "normal"
    params = {"client_id": "alice", "operation_id": "op", "arguments": {}}
    assert gateway.call(tool, **params, method="get_status").status == "succeeded"
    with pytest.raises(ExternalDenied):
        gateway.call(tool, **dict(params, client_id="bob"), method="cancel", confirmed=True)
    gateway.call(tool, **params, method="cancel", confirmed=True)
    with pytest.raises(ExternalUncertain):
        gateway.call(tool, **params, method="cancel", confirmed=True)
    assert gateway.calls == ["execute", "get_status", "cancel"]


def test_concurrent_admission_once(tmp_path: Path) -> None:
    """Резервирует внешний вызов единожды при независимых конкурентных отправках."""
    gateway = GatewayFixture(tmp_path, Ed25519PrivateKey.generate())
    tool = gateway.available("alice")["other.plan"]

    def submit(_: int) -> str:
        """Отправляет одно утверждённое действие."""
        try:
            return gateway.call(
                tool, client_id="alice", operation_id="only-once", arguments={"day": 2}, confirmed=True
            ).status
        except ExternalUncertain:
            return "uncertain"

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(submit, range(4)))
    assert outcomes.count("succeeded") == 1
    assert outcomes.count("uncertain") == 3
    assert gateway.calls == ["execute"]


def test_pending_decision_only_checks_current_connection(tmp_path: Path) -> None:
    """Сверяет статус после обрыва и запрещает перенос решения на переизданный инструмент."""
    signer = Ed25519PrivateKey.generate()
    gateway = GatewayFixture(tmp_path, signer)
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        draft = runtime.run(
            gateway.available("alice")["other.plan"], principal=principal, arguments={"day": 2}, allowed_tokens=()
        )
        refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}
        assert not gateway.calls
        gateway.outcome = "timeout"
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
        saved = gateway.catalogs.pop("api")
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
        gateway.catalogs["api"] = saved
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
        gateway.outcome = "normal"
        gateway.catalogs["api"] = _signed(signer, _body(2))
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
        assert gateway.calls == ["execute", "get_status"]
