"""Проверяет привязку категории псевдонима к полю назначения при выводе модели."""

from collections.abc import Iterator

import pytest

from src.agent_runtime.bank.graph import _resolve_intent_tokens
from src.agent_runtime.bank.models import BankIntent
from src.agent_runtime.digital.graph import _resolve_wallet_destination
from src.agent_runtime.digital.models import DigitalIntent
from src.agent_runtime.invest.graph import _validate_invest_intent_tokens
from src.agent_runtime.invest.models import InvestClarification, InvestIntent, StrategyContext
from src.agent_runtime.privacy import EntityCategory, PrivacyEngine, PrivacyPrincipal, PrivacyScope
from src.agent_runtime.supervisor import Supervisor


_OWNER = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "dialog")


@pytest.fixture
def engine() -> Iterator[PrivacyEngine]:
    """Использует отдельное временное хранилище с настоящей проверкой подписи."""
    with PrivacyEngine.for_runtime() as instance:
        yield instance


def test_bank_token_field_policy(engine: PrivacyEngine) -> None:
    """Не раскрывает чужую категорию, составное значение и токен из назначения платежа."""
    phone = engine.tokenize_value("+79990000000", category=EntityCategory.PHONE, principal=_OWNER)
    passport = engine.tokenize_value("1234 567890", category=EntityCategory.PASSPORT, principal=_OWNER)
    person = engine.tokenize_value("Пётр Иванов", category=EntityCategory.PERSON, principal=_OWNER)
    transfer = BankIntent(action="transfer", transfer_type="phone", destination=phone)
    autopayment = BankIntent(action="create_autopayment", recipient=person)
    for intent in (
        transfer.model_copy(update={"destination": passport}),
        transfer.model_copy(update={"destination": phone + phone}),
        transfer.model_copy(update={"destination": "префикс" + phone}),
        transfer.model_copy(update={"transfer_type": "account"}),
        transfer.model_copy(update={"description": passport}),
        autopayment.model_copy(update={"recipient": passport}),
        autopayment.model_copy(update={"recipient": person + person}),
    ):
        result, refs = _resolve_intent_tokens(intent, privacy_engine=engine, principal=_OWNER)
        assert result.action == "clarify" and not refs
        assert "567890" not in result.model_dump_json()
    resolved, refs = _resolve_intent_tokens(transfer, privacy_engine=engine, principal=_OWNER)
    assert resolved.destination == "+79990000000" and refs == (phone,)
    resolved, refs = _resolve_intent_tokens(autopayment, privacy_engine=engine, principal=_OWNER)
    assert resolved.recipient == "Пётр Иванов" and refs == (person,)


def test_wallet_token_field_policy(engine: PrivacyEngine) -> None:
    """Карта похожей длины и комбинации ссылок не являются номером кошелька."""
    wallet = engine.tokenize_value("5987654321098765", category=EntityCategory.WALLET, principal=_OWNER)
    card = engine.tokenize_value("4276123456789012", category=EntityCategory.CARD, principal=_OWNER)
    for value in (card, wallet + wallet, "1" + wallet):
        intent = DigitalIntent(action="transfer", receiver_identifier=value)
        denied, refs = _resolve_wallet_destination(intent, privacy_engine=engine, principal=_OWNER)
        assert denied.action == "clarify" and not refs
    allowed, refs = _resolve_wallet_destination(
        DigitalIntent(action="transfer", receiver_identifier=wallet), privacy_engine=engine, principal=_OWNER
    )
    assert allowed.receiver_identifier == "5987654321098765" and refs == (wallet,)


def test_free_text_does_not_expand_nonpayment_tokens(engine: PrivacyEngine) -> None:
    """Свободный ответ и цель стратегии не дают модели права раскрывать паспорт."""
    passport = engine.tokenize_value("1234 567890", category=EntityCategory.PASSPORT, principal=_OWNER)
    strategy = StrategyContext(
        goal="цель " + passport, horizon_months=12, liquidity="low", instruments=["AAA"], budget="100", risk="low"
    )
    with pytest.raises(InvestClarification):
        _validate_invest_intent_tokens(InvestIntent(action="design_strategy", strategy=strategy))
    supervisor = Supervisor(None, privacy_engine=engine)
    try:
        output = supervisor._format_dialog_reply("Ответ " + passport, client_id="alice", thread_id="dialog")
        assert "567890" not in output and passport not in output
    finally:
        supervisor.close()
