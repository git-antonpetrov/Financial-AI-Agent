"""Измеряет обработку на тестовой PostgreSQL. Запуск из корня через python tests/benchmarks/benchmark_tools.py."""

from collections.abc import Callable
from math import ceil
from pathlib import Path
from statistics import median
import os
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.helpers import pg_support
from tests.agent_runtime.test_tools_and_adapters import _CustomMinorUnitBankAdapter, _ForeignLedgerState

from src.agent_runtime.bank.models import BankIntent
from src.agent_runtime.bank.tools import PreparedBankAction, prepare_bank_action
from src.agent_runtime.privacy.engine import PrivacyEngine
from src.agent_runtime.privacy.models import PrivacyPrincipal, PrivacyScope
from src.agent_runtime.tools import (
    AdapterRegistry,
    ConnectionRegistry,
    ToolExecutor,
    ToolPolicyContext,
    build_default_tool_registry,
    resolve_connection,
)
from src.agent_runtime.tools.policies import evaluate_tool_policy
from src.agent_runtime.tools.results import ToolExecutionResult


def measure(name: str, run: Callable[[], object], repeats: int = 500) -> None:
    """Прогревает вызов и печатает медиану и p95 по ближайшему рангу в микросекундах."""
    run()
    samples = []
    for _ in range(repeats):
        start = perf_counter_ns()
        run()
        samples.append((perf_counter_ns() - start) / 1000)
    samples.sort()
    print(f"{name}: n={repeats}, median={median(samples):.2f} us, p95={samples[ceil(0.95 * repeats) - 1]:.2f} us")


def main() -> None:
    """Проверяет результат перед измерением и освобождает изолированное хранилище."""
    os.environ.pop("AGENT_RUNTIME_PRIVACY_KEY_FILE", None)
    with TemporaryDirectory() as tmp, pg_support.isolated_state(Path(tmp)):
        _measure_tools()


def _measure_tools() -> None:
    """Запускает измерения на данных тестовой схемы PostgreSQL."""
    registry = build_default_tool_registry()
    adapter = _CustomMinorUnitBankAdapter(_ForeignLedgerState())
    connections = ConnectionRegistry()
    adapters = AdapterRegistry()
    owner = "client-1"
    connections.register(adapter.build_trusted_connection(owner_client_id=owner))
    adapters.register(adapter)
    ctx = ToolPolicyContext(caller_client_id=owner)
    spec = registry.get("bank.get_accounts.v1")
    args = {"client_id": owner, "connection_id": adapter.connection_id}
    request = spec.input_model.model_validate(args)
    executor = ToolExecutor(registry, connections, adapters)
    engine = PrivacyEngine.for_runtime()
    protected = ToolExecutor(registry, connections, adapters, privacy_engine=engine)
    principal = PrivacyPrincipal(owner, PrivacyScope.TOOL_RESULT, "benchmark")
    intent = BankIntent(
        action="transfer", account_id="EXT-ACC-77", transfer_type="phone", destination="+79991112233", amount="150.25"
    )
    statement = [{"amount": "150.25", "description": "Оплата, +79991112233"} for _ in range(50)]

    def read() -> ToolExecutionResult:
        """Читает счета с резервной очисткой без активной сессии privacy."""
        return executor.execute_or_raise(tool_id=spec.tool_id, arguments=args, policy_context=ctx)

    def read_private() -> ToolExecutionResult:
        """Проверяет обработку результата в области владельца."""
        return protected.execute_or_raise(
            tool_id=spec.tool_id, arguments=args, policy_context=ctx, privacy_principal=principal
        )

    def prepare() -> PreparedBankAction:
        """Готовит проект перевода без отправки."""
        return prepare_bank_action(
            client_id=owner,
            thread_id="bench",
            intent=intent,
            tool_executor=executor,
            connection_registry=connections,
            adapter_registry=adapters,
            connection_id=adapter.connection_id,
            provider_id=adapter.provider_id,
        )

    try:
        output = read().data.model_dump()
        assert len(read_private().data.accounts) == len(output["accounts"]) == 2
        assert prepare().confirmation is not None
        measure("registry", lambda: registry.get(spec.tool_id))
        measure("connection", lambda: resolve_connection(connections, owner_client_id=owner, domain=spec.domain))
        measure("input", lambda: spec.input_model.model_validate(args))
        measure("policy", lambda: evaluate_tool_policy(spec, request, connections, ctx))
        measure("output", lambda: spec.output_model.model_validate(output))
        measure("read", read)
        measure("prepare", prepare, 100)
        measure("read+privacy", read_private, 30)
        measure("privacy/50", lambda: engine.depersonalize_structured(statement, principal=principal), 20)
    finally:
        engine.close()


if __name__ == "__main__":
    main()
