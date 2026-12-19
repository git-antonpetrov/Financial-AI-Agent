"""Проверяет каталог шаблонов, разбор дат, модельного автора и компилятор смарт-контрактов."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from src.agent_runtime.agents.digital_ruble.author import ContractAuthor
from src.agent_runtime.agents.digital_ruble.catalog import TemplateCatalog
from src.agent_runtime.agents.digital_ruble.compiler import compile_and_simulate
from src.agent_runtime.agents.digital_ruble.dates import parse_contract_datetime
from src.agent_runtime.agents.digital_ruble.models import (
    DigitalAdapterCapabilities,
    DigitalAuthorError,
    StructuredDealConditions,
    canonical_json,
)
from src.agent_runtime.agents.digital_ruble.smart_contracts import SmartContractSandbox


def test_catalog_checks_required_receiver_and_expiry_support(tmp_path: Path) -> None:
    """Отклоняет полное совпадение, если отсутствует получатель или не поддерживается срок."""
    built_in = TemplateCatalog().load()
    schedule_template = next(template for template in built_in.templates if template.trigger_kind == "schedule")
    schedule_template.supports_expiry = False
    built_in.templates = [schedule_template]
    path = tmp_path / "catalog.json"
    path.write_text(built_in.model_dump_json(), encoding="utf-8")
    catalog = TemplateCatalog(path)
    conditions = StructuredDealConditions(
        amount="2000.00",
        timezone="Europe/Moscow",
        scheduled_at="2026-12-11T12:00:00+03:00",
        expires_at="2026-12-11T17:00:00+03:00",
    )

    partial = catalog.search(conditions, receiver_wallet_id="")
    assert partial.outcome == "partial_match"
    assert partial.uncovered_conditions == ("receiver_wallet_id_required", "expires_at_not_supported")

    adjusted = conditions.model_copy(update={"expires_at": None})
    exact = catalog.search(adjusted, receiver_wallet_id="wallet-bob")
    assert exact.outcome == "exact_match"
    assert exact.spec is not None and exact.spec.expires_at is None


@pytest.mark.parametrize(
    "incomplete",
    ["2026-11-01", "2026-11-01T01:30:00", "2026-03-08T02:30:00"],
)
def test_contract_dates_require_unambiguous_local_time(incomplete: str) -> None:
    """Отклоняет дату без времени и местное время в интервале перевода часов, принимает явное смещение."""
    with pytest.raises(ValueError):
        parse_contract_datetime(incomplete, "America/New_York")

    explicit = parse_contract_datetime("2026-11-01T01:30:00-05:00", "America/New_York")
    assert explicit is not None
    assert explicit.astimezone(UTC).isoformat() == "2026-11-01T06:30:00+00:00"


@pytest.mark.parametrize("change", ["global", "event", "none"])
def test_author_preserves_sources_for_each_event(change: str) -> None:
    """Сверяет источники событий из условий сделки с ответом автора контрактов."""
    model = Mock()
    catalog = TemplateCatalog()
    author = ContractAuthor(model)
    event_oracles = {"delivery_confirmed": ["delivery_oracle"], "acceptance_confirmed": ["acceptance_oracle"]}
    trusted_oracles = ["delivery_oracle", "acceptance_oracle"]
    conditions = StructuredDealConditions(
        amount="4000.00",
        timezone="UTC",
        expires_at="2026-12-10T12:00:00+00:00",
        required_events=list(event_oracles),
        trusted_oracles=trusted_oracles,
        event_oracles=event_oracles,
    )
    catalog_result = catalog.search(conditions, receiver_wallet_id="wallet-bob")
    assert catalog_result.outcome == "no_match"

    author_response = {
        "condition_type": "multi_event_escrow",
        "timezone": "UTC",
        "expires_at": conditions.expires_at,
        "required_events": list(event_oracles),
        "allowed_events": list(event_oracles),
        "trusted_oracles": trusted_oracles + (["logistics_tracker"] if change == "global" else []),
        "event_oracles": (
            {**event_oracles, "delivery_confirmed": ["acceptance_oracle"]} if change == "event" else event_oracles
        ),
        "on_execute": "transfer_to_receiver",
        "on_expire": "refund_to_creator",
        "allow_cancel": True,
    }
    model.generate_structured.return_value = json.dumps(author_response)

    if change == "none":
        spec = author.author_contract(conditions, catalog_result=catalog_result)
        assert spec.event_oracles == {event: tuple(oracles) for event, oracles in event_oracles.items()}
    else:
        with pytest.raises(DigitalAuthorError, match="Автор контрактов изменил"):
            author.author_contract(conditions, catalog_result=catalog_result)
    model.generate_structured.assert_called_once()


def test_catalog_outcomes_and_author_blocking(tmp_path: Path) -> None:
    """Проверяет partial_match, exact_match, catalog_error и запрет вызова автора при исходе != no_match."""
    model = Mock()
    catalog = TemplateCatalog()
    author = ContractAuthor(model)
    future_exp = (datetime.now(UTC) + timedelta(days=3)).replace(microsecond=0).isoformat()
    future_sched = (datetime.now(UTC) + timedelta(days=1)).replace(microsecond=0).isoformat()

    # 1. partial_match: одно событие delivery_confirmed, но allow_cancel=False не покрывается шаблоном.
    partial_cond = StructuredDealConditions(
        amount="500.00",
        timezone="Europe/Moscow",
        expires_at=future_exp,
        required_events=["delivery_confirmed"],
        allow_cancel=False,
    )
    partial_res = catalog.search(partial_cond, receiver_wallet_id="wallet-bob")
    assert partial_res.outcome == "partial_match"
    assert "allow_cancel_policy_mismatch" in partial_res.uncovered_conditions
    with pytest.raises(DigitalAuthorError, match="отличен от no_match"):
        author.author_contract(partial_cond, catalog_result=partial_res)
    assert author.calls == 0

    # После согласия на allow_cancel=True шаблон single_oracle_escrow совпадает полностью.
    adjusted = partial_cond.model_copy(update={"allow_cancel": True})
    rebuilt = catalog.search(adjusted, receiver_wallet_id="wallet-bob")
    assert rebuilt.outcome == "exact_match"
    assert rebuilt.spec is not None
    assert rebuilt.spec.template_id == "single_oracle_escrow"
    assert rebuilt.spec.allow_cancel is True

    # 2. exact_match для расписания блокирует вызов автора.
    sched_cond = StructuredDealConditions(
        amount="500.00",
        timezone="Europe/Moscow",
        scheduled_at=future_sched,
    )
    exact_res = catalog.search(sched_cond, receiver_wallet_id="wallet-bob")
    assert exact_res.outcome == "exact_match"
    with pytest.raises(DigitalAuthorError, match="отличен от no_match"):
        author.author_contract(sched_cond, catalog_result=exact_res)
    assert author.calls == 0

    # 3. catalog_error (битый и отсутствующий каталог) также блокирует вызов автора.
    broken_path = tmp_path / "broken_catalog.json"
    broken_path.write_text("{not-valid-json", encoding="utf-8")
    broken_res = TemplateCatalog(broken_path).search(sched_cond, receiver_wallet_id="wallet-bob")
    assert broken_res.outcome == "catalog_error"
    with pytest.raises(DigitalAuthorError):
        author.author_contract(sched_cond, catalog_result=broken_res)
    assert author.calls == 0
    model.generate_structured.assert_not_called()

    missing_res = TemplateCatalog(tmp_path / "does_not_exist.json").search(sched_cond, receiver_wallet_id="wallet-bob")
    assert missing_res.outcome == "catalog_error"


def test_compiler_author_injection_safety_and_allow_cancel_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    """Блокирует инъекцию кода и недоверенного оракула в авторе, проверяет validate_code и предупреждение отмены."""
    validate_calls: list[str] = []
    orig_validate = SmartContractSandbox.validate_code

    def spy_validate(code: str) -> None:
        """Регистрирует переданный в песочницу исходный код и выполняет штатную проверку."""
        validate_calls.append(code)
        orig_validate(code)

    monkeypatch.setattr(SmartContractSandbox, "validate_code", staticmethod(spy_validate))

    future_exp = (datetime.now(UTC) + timedelta(days=3)).replace(microsecond=0).isoformat()
    future_sched = (datetime.now(UTC) + timedelta(days=1)).replace(microsecond=0).isoformat()
    catalog = TemplateCatalog()

    multi_cond = StructuredDealConditions(
        amount="1500.00",
        timezone="UTC",
        expires_at=future_exp,
        required_events=["delivery_confirmed", "acceptance_confirmed"],
    )
    no_match_res = catalog.search(multi_cond, receiver_wallet_id="wallet-bob")
    assert no_match_res.outcome == "no_match"

    # 1. Инъекция лишнего поля contract_code в ответе автора отклоняется.
    model = Mock()
    model.generate_structured.return_value = json.dumps(
        {
            "condition_type": "multi_event",
            "timezone": "UTC",
            "expires_at": future_exp,
            "required_events": ["delivery_confirmed", "acceptance_confirmed"],
            "allowed_events": ["delivery_confirmed", "acceptance_confirmed"],
            "trusted_oracles": ["delivery_oracle", "acceptance_oracle"],
            "on_execute": "transfer_to_receiver",
            "on_expire": "refund_to_creator",
            "allow_cancel": True,
            "contract_code": "__import__('os').system('echo pwn')",
        }
    )
    with pytest.raises(DigitalAuthorError):
        ContractAuthor(model).author_contract(multi_cond, catalog_result=no_match_res)

    # 2. Недоверенный оракул от автора отклоняется.
    model.generate_structured.return_value = json.dumps(
        {
            "condition_type": "multi_event",
            "timezone": "UTC",
            "expires_at": future_exp,
            "required_events": ["delivery_confirmed", "acceptance_confirmed"],
            "allowed_events": ["delivery_confirmed", "acceptance_confirmed"],
            "trusted_oracles": ["rogue_oracle"],
            "on_execute": "transfer_to_receiver",
            "on_expire": "refund_to_creator",
            "allow_cancel": True,
        }
    )
    with pytest.raises(DigitalAuthorError, match="недоверенный"):
        ContractAuthor(model).author_contract(multi_cond, catalog_result=no_match_res)

    # 3. Контракт с allow_cancel=False проходит AST-проверку и формирует предупреждение об отмене.
    no_cancel_cond = StructuredDealConditions(
        amount="700.00",
        timezone="Europe/Moscow",
        scheduled_at=future_sched,
        allow_cancel=False,
    )
    exact_res = catalog.search(no_cancel_cond, receiver_wallet_id="wallet-bob")
    assert exact_res.outcome == "exact_match" and exact_res.spec is not None
    artifact = compile_and_simulate(
        exact_res.spec,
        creator_wallet_id="wallet-alice",
        receiver_wallet_id="wallet-bob",
        capabilities=DigitalAdapterCapabilities(),
    )
    assert len(validate_calls) >= 1
    assert "def execute(ctx):" in validate_calls[-1]
    assert artifact.spec.allow_cancel is False
    assert artifact.simulation.passed is True
    assert artifact.simulation.cancel_warning is not None
    assert "запрещена" in artifact.simulation.cancel_warning.lower()


def test_canonical_json_handles_finite_decimal_and_rejects_non_finite() -> None:
    """Сериализует конечный Decimal в строку и отклоняет NaN и Infinity."""
    assert canonical_json({"amount": Decimal("123.45")}) == '{"amount":"123.45"}'
    with pytest.raises(ValueError):
        canonical_json({"amount": Decimal("NaN")})
    with pytest.raises(ValueError):
        canonical_json({"amount": Decimal("Infinity")})
