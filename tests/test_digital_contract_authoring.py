"""Проверяет исходные условия цифрового контракта при поиске и подготовке черновика."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock

import pytest

from src.agent_runtime.digital.author import ContractAuthor
from src.agent_runtime.digital.catalog import TemplateCatalog
from src.agent_runtime.digital.models import (
    DigitalAdapterCapabilities,
    DigitalAuthorError,
    DigitalClarification,
    DigitalIntent,
    DigitalService,
    StructuredDealConditions,
)
from src.agent_runtime.digital.store import DigitalStore
from src.agent_runtime.digital.tools import DigitalTools


@pytest.fixture
def draft_tools(tmp_path: Path) -> Iterator[tuple[DigitalTools, Mock, Mock]]:
    """Открывает временный журнал и учебные адаптеры для подготовки черновика."""
    service = Mock(spec=DigitalService)
    service.connection_id = "digital-test-catalog"
    service.capabilities = DigitalAdapterCapabilities()
    service.get_wallet.return_value = {
        "id": "wallet-alice", "client_id": "alice", "status": "active", "balance": "6000.00",
        "wallet_number": "1234****5678",
    }
    service.lookup_wallet.return_value = {
        "id": "wallet-bob", "client_id": "bob", "status": "active", "wallet_number": "1234****6789",
    }
    model = Mock()
    store = DigitalStore(tmp_path / "drafts.sqlite")
    try:
        tools = DigitalTools(
            service, store, TemplateCatalog(), ContractAuthor(model), clock=lambda: datetime(2026, 3, 1, tzinfo=UTC),
        )
        yield tools, service, model
    finally:
        store.close()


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
def test_contract_draft_requires_unambiguous_local_time(
    draft_tools: tuple[DigitalTools, Mock, Mock], incomplete: str,
) -> None:
    """Уточняет дату без времени и местное время в интервале перевода часов."""
    tools, service, _ = draft_tools
    intent = DigitalIntent(
        action="create_smart_contract", amount="2000.00", receiver_identifier="bob",
        timezone="America/New_York", scheduled_at=incomplete,
    )
    with pytest.raises(DigitalClarification) as clarification:
        tools.prepare_details(intent, client_id="alice", thread_id="schedule")
    assert clarification.value.data["missing_fields"] == ["scheduled_at"]
    service.get_wallet.assert_not_called()

    explicit = DigitalIntent(action="create_smart_contract", scheduled_at="2026-11-01T01:30:00-05:00")
    details, _ = tools.prepare_details(explicit, client_id="alice", thread_id="schedule")
    assert details["request"]["scheduled_at"] == "2026-11-01T06:30:00+00:00"


@pytest.mark.parametrize("change", ["global", "event", "none"])
def test_author_preserves_and_displays_sources_for_each_event(
    draft_tools: tuple[DigitalTools, Mock, Mock], change: str,
) -> None:
    """Сверяет источники из запроса с ответом автора и с условиями подтверждения."""
    tools, _, model = draft_tools
    event_oracles = {"delivery_confirmed": ["delivery_oracle"], "acceptance_confirmed": ["acceptance_oracle"]}
    trusted_oracles = ["delivery_oracle", "acceptance_oracle"]
    intent = DigitalIntent(
        action="create_smart_contract", amount="4000.00", receiver_identifier="bob", timezone="UTC",
        expires_at="2026-12-10T12:00:00+00:00", required_events=list(event_oracles),
        trusted_oracles=trusted_oracles, event_oracles=event_oracles,
    )
    author_response = {
        "condition_type": "multi_event_escrow",
        "timezone": "UTC",
        "expires_at": intent.expires_at,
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
        details, _ = tools.prepare_details(intent, client_id="alice", thread_id="escrow")
        assert details["display"]["event_oracles"] == event_oracles
        assert details["request"]["contract_spec"]["event_oracles"] == event_oracles
    else:
        with pytest.raises(DigitalAuthorError, match="Автор контрактов изменил"):
            tools.prepare_details(intent, client_id="alice", thread_id="escrow")
    model.generate_structured.assert_called_once()
