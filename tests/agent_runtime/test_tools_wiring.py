"""Проверяет сборку графов с независимыми адаптерами без учебных сервисов."""

import ast
from contextlib import ExitStack
from dataclasses import replace
from decimal import Decimal
from itertools import product
import os
from pathlib import Path

import pytest

from src.agent_runtime import execution
from src.agent_runtime.adapters.wiring import build_runtime_tool_context
from src.agent_runtime.privacy import EntityCategory, PrivacyEngine, PrivacyPrincipal, PrivacyScope
from src.agent_runtime.tools.connections import resolve_connection
from src.agent_runtime.tools.contracts import ToolDomain
from src.agent_runtime.tools.errors import DomainConstraintError, ToolErrorCode
from src.agent_runtime.tools.policies import ToolPolicyContext
from tests.agent_runtime.test_agent_runtime_bank import FakeBankService

_DOMAINS = (ToolDomain.BANK, ToolDomain.INVEST, ToolDomain.DIGITAL)


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Исключает настройки рабочего окружения из тестовой конфигурации."""
    for key in tuple(os.environ):
        if key.startswith("AGENT_RUNTIME_"):
            monkeypatch.delenv(key)


@pytest.mark.parametrize("enabled", list(product((True, False), repeat=3)))
def test_financial_domain_combinations(monkeypatch: pytest.MonkeyPatch, enabled: tuple[bool, bool, bool]) -> None:
    """Проверяет, что прежние параметры окружения больше не включают учебных провайдеров."""
    for domain, active in zip(_DOMAINS, enabled, strict=True):
        if active:
            prefix = f"AGENT_RUNTIME_{domain.value.upper()}_"
            monkeypatch.setenv(prefix + "PROVIDER", "simulation")
            monkeypatch.setenv(prefix + "URL", "https://invalid.test")
    monkeypatch.setenv("AGENT_RUNTIME_INVEST_PAPER_ENABLED", "true")
    with ExitStack() as stack:
        supervisor = execution._open_supervisor(stack, model=None, decision=False, client_id="alice")
        registry = supervisor._connection_registry
        assert registry is not None and registry.list_for_owner("bob") == ()
        for domain in _DOMAINS:
            assert registry.list_for_owner("alice", domain=domain) == ()
        assert supervisor._bank is None and supervisor._invest is None and supervisor._digital is None


def test_unsupported_tool_name_not_returned_or_logged() -> None:
    """Исключает отражение произвольного ввода в результате и аудите диспетчера."""
    ctx = build_runtime_tool_context(owner_client_id="alice")
    raw_name = "external.method." + "x" * 2048
    result = ctx.tool_executor.execute(
        tool_id=raw_name, arguments={}, policy_context=ToolPolicyContext(caller_client_id="alice"),
    )
    assert not result.ok and result.error.code == ToolErrorCode.TOOL_NOT_FOUND
    assert result.audit.tool_id == "unknown.tool" and not result.audit.external_called
    assert "external.method" not in result.model_dump_json()


def test_runtime_dependency_boundaries() -> None:
    """Проверяет направления статических импортов между доменами, транспортом и симуляциями."""
    runtime = Path(execution.__file__).parent
    for source in runtime.rglob("*.py"):
        tree = ast.parse(source.read_text(encoding="utf-8-sig"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                modules = [f"{node.module or ''}.{alias.name}" for alias in node.names]
            elif isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            else:
                continue
            for name in modules:
                parts = name.split(".")
                assert "simulations" not in parts and "tests" not in parts, (source, name)
                if source.name in {"supervisor.py", "graph.py", "tools.py", "engine.py", "sources.py"}:
                    assert not {"HttpBankClient", "HttpInvestClient", "HttpDigitalClient", "httpx"}.intersection(
                        parts
                    ), (source, name)


def test_zero_limit_stays_in_force() -> None:
    """Исключает изменение лимита после регистрации и потерю нулевого порога при выборе ограничения."""
    ctx = build_runtime_tool_context(owner_client_id="alice", bank_service=FakeBankService(client_id="alice"))
    registry = ctx.connection_registry
    connection, = registry.list_for_owner("alice", domain=ToolDomain.BANK)
    locked = replace(connection, limits={"max_amount": Decimal("0"), "max_operation_amount": Decimal("20")})
    registry.register(locked, replace_existing=True)
    with pytest.raises(TypeError):
        locked.limits["max_amount"] = Decimal("100")
    with pytest.raises(DomainConstraintError):
        resolve_connection(registry, owner_client_id="alice", domain=ToolDomain.BANK, amount=Decimal("0.01"))


def test_executor_limits_disclosure_to_permitted_field_and_owner() -> None:
    """Запрещает чужого владельца, смену области и подмену категории до обращения к провайдеру."""
    calls = []

    class Directory:
        """Записывает только полученный реквизит в изолированном тесте."""

        connection_id = "directory"

        def lookup_wallet(self, identifier: str) -> dict[str, str]:
            """Возвращает учебный ответ на поиск получателя."""
            calls.append(identifier)
            return {"id": "wallet-test", "wallet_number": identifier, "status": "active"}

    alice = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "dialog")
    bob = PrivacyPrincipal("bob", PrivacyScope.DIALOG, "dialog")
    other = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "other")
    number = "5987654321098765"
    with PrivacyEngine.for_runtime() as engine:
        ctx = build_runtime_tool_context(owner_client_id="alice", privacy_engine=engine, digital_service=Directory())
        wallet = engine.tokenize_value(number, category=EntityCategory.WALLET, principal=alice)
        passport = engine.tokenize_value("1234 567890", category=EntityCategory.PASSPORT, principal=alice)
        foreign = engine.tokenize_value(number, category=EntityCategory.WALLET, principal=bob)
        policy = ToolPolicyContext(caller_client_id="alice", thread_id="dialog")
        for tool_id, arguments in (
            ("digital.lookup_wallet.v1", {"receiver_identifier": number}),
            ("digital.reconcile_contract.v1", {"contract_id": "contract-1", "receiver_wallet_id": wallet}),
        ):
            denied = ctx.tool_executor.execute(
                tool_id=tool_id, arguments={"client_id": "alice", **arguments},
                policy_context=replace(policy, privacy_consent_granted=False), privacy_principal=alice,
            )
            assert denied.error.code == ToolErrorCode.PRIVACY_CONSENT_REQUIRED
            assert not denied.audit.external_called and number not in denied.model_dump_json()
        assert calls == []
        for principal, token, extra in (
            (bob, foreign, ()), (alice, foreign, ()), (alice, wallet, (bob,)), (other, wallet, (alice,)),
            (alice, passport, ()), (alice, wallet + passport, ()),
        ):
            result = ctx.tool_executor.execute(
                tool_id="digital.lookup_wallet.v1", arguments={"client_id": "alice", "receiver_identifier": token},
                policy_context=policy, privacy_principal=principal, extra_allowed_principals=extra,
            )
            assert not result.ok and not result.audit.external_called
            assert number not in result.model_dump_json()
        assert calls == []
        result = ctx.tool_executor.execute(
            tool_id="digital.lookup_wallet.v1", arguments={"client_id": "alice", "receiver_identifier": wallet},
            policy_context=policy, privacy_principal=alice,
        )
        assert result.ok and result.audit.external_called
        assert calls == [number]
        assert number not in result.model_dump_json()

@pytest.mark.parametrize("change", ["accounts", "history", "permissions", "disabled"])
def test_analytics_rechecks_bank_access(change: str) -> None:
    """Не читает банк после запрета доступа, даже когда аналитическое подключение осталось активным."""
    from src.agent_runtime.analytics.store import AnalyticsStore
    from src.agent_runtime.tools.connections import ConnectionStatus

    service = FakeBankService()
    store = AnalyticsStore()
    try:
        ctx = build_runtime_tool_context(owner_client_id="client-1", bank_service=service, analytics_store=store)
        registry = ctx.connection_registry
        origin, = registry.list_for_owner("client-1", domain=ToolDomain.BANK)
        if change == "permissions":
            limited = replace(origin, permissions=frozenset({"bank:write"}))
        elif change == "disabled":
            limited = replace(origin, status=ConnectionStatus.DISABLED)
        else:
            caps = replace(
                origin.domain_capabilities, supports_accounts=change != "accounts", supports_transactions=change != "history"
            )
            limited = replace(origin, domain_capabilities=caps)
        registry.register(limited, replace_existing=True)
        result = ctx.tool_executor.execute(
            tool_id="analytics.bank_snapshot.v1", arguments={"client_id": "client-1", "include_history": True},
            policy_context=ToolPolicyContext(caller_client_id="client-1"),
        )
        assert result.error.code == {
            "accounts": ToolErrorCode.OPERATION_UNSUPPORTED,
            "history": ToolErrorCode.OPERATION_UNSUPPORTED,
            "permissions": ToolErrorCode.INSUFFICIENT_PERMISSIONS,
            "disabled": ToolErrorCode.CONNECTION_DISABLED,
        }[change]
        assert service.calls == []
    finally:
        store.close()
