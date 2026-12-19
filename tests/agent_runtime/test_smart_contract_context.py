import sys
import os
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))

import pytest
from src.agent_runtime.agents.digital_ruble.smart_contracts import (
    ContractContext as PackageContractContext,
    SandboxExecutionError as PackageSandboxExecutionError,
    SmartContractSandbox as PackageSmartContractSandbox,
)
from src.agent_runtime.agents.digital_ruble.smart_contracts.context import ContractContext
from src.agent_runtime.agents.digital_ruble.smart_contracts.sandbox import (
    SandboxExecutionError,
    SmartContractSandbox,
)


def test_valid_transfer_within_limit():
    ctx = ContractContext("c-1", "w-creator", "w-receiver", 1000.0, "fulfilled")
    ctx.transfer("w-creator", "w-receiver", 500.0)
    ctx.transfer("w-creator", "w-receiver", 500.0)
    assert len(ctx._requested_transfers) == 2
    assert sum(t["amount"] for t in ctx._requested_transfers) == 1000.0


def test_transfer_exceeding_contract_amount():
    ctx = ContractContext("c-1", "w-creator", "w-receiver", 100.0, "fulfilled")
    with pytest.raises(ValueError, match="превышает лимит"):
        ctx.transfer("w-creator", "w-receiver", 100.01)


def test_cumulative_transfers_exceeding_limit():
    ctx = ContractContext("c-1", "w-creator", "w-receiver", 100.0, "fulfilled")
    ctx.transfer("w-creator", "w-receiver", 60.0)
    with pytest.raises(ValueError, match="превышает лимит"):
        ctx.transfer("w-creator", "w-receiver", 40.01)


def test_transfer_from_non_creator_rejected():
    ctx = ContractContext("c-1", "w-creator", "w-receiver", 100.0, "fulfilled")
    with pytest.raises(ValueError, match="только из заблокированного депозита создателя"):
        ctx.transfer("w-receiver", "w-creator", 50.0)


def test_transfer_to_unknown_wallet_rejected():
    ctx = ContractContext("c-1", "w-creator", "w-receiver", 100.0, "fulfilled")
    with pytest.raises(ValueError, match="только участник смарт-контракта"):
        ctx.transfer("w-creator", "w-hacker", 50.0)


def test_transfer_to_self_rejected():
    ctx = ContractContext("c-1", "w-creator", "w-receiver", 100.0, "fulfilled")
    with pytest.raises(ValueError, match="не могут совпадать"):
        ctx.transfer("w-creator", "w-creator", 50.0)


def test_transfer_negative_or_zero_amount():
    ctx = ContractContext("c-1", "w-creator", "w-receiver", 100.0, "fulfilled")
    with pytest.raises(ValueError, match="строго больше нуля"):
        ctx.transfer("w-creator", "w-receiver", 0.0)
    with pytest.raises(ValueError, match="строго больше нуля"):
        ctx.transfer("w-creator", "w-receiver", -10.0)


@pytest.mark.parametrize("amount", ["0.004", "1.005", "NaN", "Infinity"])
def test_transfer_requires_finite_whole_kopeks(amount: str) -> None:
    """Не записывает перевод, если сумма не выражается в целых копейках."""
    ctx = ContractContext("c-1", "w-creator", "w-receiver", 100.0, "fulfilled")
    with pytest.raises(ValueError):
        ctx.transfer("w-creator", "w-receiver", amount)
    assert ctx._requested_transfers == []


def test_context_amount_and_identifiers_immutable():
    """Тест защиты от модификации лимита суммы контракта и идентификаторов (SEC-04)."""
    ctx = ContractContext("c-1", "w-creator", "w-receiver", 100.0, "fulfilled")
    with pytest.raises(AttributeError, match="Модификация защищенного атрибута"):
        ctx.amount = 999999.0

    with pytest.raises(AttributeError, match="Модификация защищенного атрибута"):
        ctx.creator_id = "w-attacker"

    with pytest.raises(AttributeError, match="Модификация защищенного атрибута"):
        ctx._amount = 999999.0


def test_smart_contracts_reexports_identity():
    """Проверяет реэкспорты DSL и песочницы в src.agent_runtime.agents.digital_ruble.smart_contracts."""
    assert PackageContractContext is ContractContext
    assert PackageSandboxExecutionError is SandboxExecutionError
    assert PackageSmartContractSandbox is SmartContractSandbox


def test_events_require_trusted_oracle_when_configured():
    """При непустом trusted_oracles отклоняет события без доверенного oracle_name."""
    ctx_restricted = ContractContext(
        "c-oracle",
        "w-creator",
        "w-receiver",
        100.0,
        "pending",
        trusted_oracles=["trusted_a"],
        events={
            "str_ev": "fulfilled",
            "none_ev": {"status": "fulfilled", "oracle_name": None},
            "blank_ev": {"status": "fulfilled", "oracle_name": "  "},
            "untrusted_ev": {"status": "fulfilled", "oracle_name": "rogue"},
            "ok_ev": {"status": "fulfilled", "oracle_name": "trusted_a"},
        },
    )
    assert ctx_restricted.get_event_status("str_ev") == "pending"
    assert ctx_restricted.get_event_status("none_ev") == "pending"
    assert ctx_restricted.get_event_status("blank_ev") == "pending"
    assert ctx_restricted.get_event_status("untrusted_ev") == "pending"
    assert ctx_restricted.get_event_status("ok_ev") == "fulfilled"

    # Без trusted_oracles строковый формат по-прежнему принимается
    ctx_open = ContractContext(
        "c-open",
        "w-creator",
        "w-receiver",
        100.0,
        "pending",
        events={"str_ev": "fulfilled"},
    )
    assert ctx_open.get_event_status("str_ev") == "fulfilled"


def test_events_respect_occurred_at_and_expires_at():
    """Игнорирует будущие, просроченные и некорректные метки occurred_at событий."""
    now_dt = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
    exp_dt = datetime(2026, 12, 10, 18, 0, tzinfo=UTC)

    ctx = ContractContext(
        "c-time",
        "w-creator",
        "w-receiver",
        100.0,
        "pending",
        current_datetime=now_dt,
        expires_at=exp_dt,
        trusted_oracles=["oracle_a"],
        events={
            "timely_dt": {"status": "fulfilled", "oracle_name": "oracle_a", "occurred_at": now_dt - timedelta(minutes=1)},
            "timely_iso": {
                "status": "fulfilled",
                "oracle_name": "oracle_a",
                "occurred_at": "2026-12-10T11:30:00Z",
            },
            "no_timestamp": SimpleNamespace(status="fulfilled", oracle_name="oracle_a"),
            "future_ev": {
                "status": "fulfilled",
                "oracle_name": "oracle_a",
                "occurred_at": now_dt + timedelta(seconds=1),
            },
            "bad_ts": {"status": "fulfilled", "oracle_name": "oracle_a", "occurred_at": "not-a-datetime"},
            "bad_type_ts": {"status": "fulfilled", "oracle_name": "oracle_a", "occurred_at": 123456},
        },
    )
    assert ctx.get_event_status("timely_dt") == "fulfilled"
    assert ctx.get_event_status("timely_iso") == "fulfilled"
    assert ctx.get_event_status("no_timestamp") == "fulfilled"
    assert ctx.get_event_status("future_ev") == "pending"
    assert ctx.get_event_status("bad_ts") == "pending"
    assert ctx.get_event_status("bad_type_ts") == "pending"

    # На границе и после expires_at события отклоняются
    ctx_after = ContractContext(
        "c-late",
        "w-creator",
        "w-receiver",
        100.0,
        "pending",
        current_datetime=exp_dt + timedelta(hours=1),
        expires_at=exp_dt,
        trusted_oracles=["oracle_a"],
        events={
            "before_exp": {
                "status": "fulfilled",
                "oracle_name": "oracle_a",
                "occurred_at": exp_dt - timedelta(seconds=1),
            },
            "exact_exp": {"status": "fulfilled", "oracle_name": "oracle_a", "occurred_at": exp_dt},
            "after_exp": {
                "status": "fulfilled",
                "oracle_name": "oracle_a",
                "occurred_at": exp_dt + timedelta(minutes=5),
            },
        },
    )
    assert ctx_after.get_event_status("before_exp") == "fulfilled"
    assert ctx_after.get_event_status("exact_exp") == "pending"
    assert ctx_after.get_event_status("after_exp") == "pending"
