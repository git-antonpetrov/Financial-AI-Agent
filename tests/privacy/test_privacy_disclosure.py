"""Проверяет привязку категории псевдонима к полю назначения при выводе модели."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from src.agent_runtime.agents.supervisor.graph import Supervisor
from src.agent_runtime.privacy import EntityCategory, PrivacyEngine, PrivacyPrincipal, PrivacyScope
from src.agent_runtime.privacy.policies import permits_tool_token
from src.agent_runtime.shared.models import mask_account_number, mask_card_number, mask_wallet_number
from src.agent_runtime.tools.connectors.gateway import ExternalDenied
from src.agent_runtime.tools.connectors.runtime import DynamicRuntime
from src.common.wire.connector import ExternalTool, WireResult


_OWNER = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "dialog")


class _StubGateway:
    """Минимальный шлюз коннектора для проверки раскрытия полей без сети."""

    def available(self, client_id: str) -> dict[str, ExternalTool]:
        """Возвращает пустой каталог инструментов."""
        _ = client_id
        return {}

    def call(
        self,
        tool: ExternalTool,
        *,
        client_id: str,
        arguments: dict[str, Any],
        operation_id: str,
        method: str = "execute",
        confirmed: bool = False,
    ) -> WireResult:
        """Возвращает успешную заглушку без сетевого запроса."""
        _ = tool, client_id, arguments, method, confirmed
        return WireResult(operation_id=operation_id, status="succeeded", data={})


def _tool(*, effect: str = "write", disclose: dict[str, str] | None = None) -> ExternalTool:
    """Создаёт тестовое описание внешнего инструмента с политикой раскрытия полей."""
    schema = {
        "type": "object",
        "properties": {
            "destination": {"type": "string"},
            "description": {"type": "string"},
        },
        "required": ["destination"],
        "additionalProperties": False,
    }
    return ExternalTool(
        tool_id="test.transfer",
        domain="bank",
        version=1,
        description="Тестовый перевод",
        effect=effect,
        input_schema=schema,
        output_schema={"type": "object", "properties": {}, "additionalProperties": False},
        connection_id="conn-1",
        provider_id="provider-1",
        owners=["alice"],
        kind="api",
        digest="a" * 64,
        supports_status=effect == "write",
        supports_cancel=False,
        disclose=disclose or {},
    )


@pytest.fixture
def engine() -> Iterator[PrivacyEngine]:
    """Использует отдельное временное хранилище с настоящей проверкой подписи."""
    with PrivacyEngine.for_runtime() as instance:
        yield instance


def test_dynamic_token_field_policy(engine: PrivacyEngine, tmp_path: Path) -> None:
    """Не раскрывает чужую категорию, составное значение и токен в неразрешённом поле."""
    phone = engine.tokenize_value("+79990000000", category=EntityCategory.PHONE, principal=_OWNER)
    passport = engine.tokenize_value("1234 567890", category=EntityCategory.PASSPORT, principal=_OWNER)
    person = engine.tokenize_value("Пётр Иванов", category=EntityCategory.PERSON, principal=_OWNER)
    runtime = DynamicRuntime(_StubGateway(), engine, str(tmp_path / "state.db"))

    phone_tool = _tool(disclose={"destination": "phone"})
    person_tool = _tool(disclose={"destination": "person"})
    with pytest.raises(ValueError, match="Чтение не разрешает восстановление"):
        _tool(effect="read", disclose={"destination": "phone"})
    read_tool = _tool(effect="read", disclose={})

    for tool, args, tokens in (
        (phone_tool, {"destination": passport}, (passport,)),
        (phone_tool, {"destination": phone + phone}, (phone,)),
        (phone_tool, {"destination": "префикс" + phone}, (phone,)),
        (phone_tool, {"destination": phone, "description": passport}, (phone, passport)),
        (read_tool, {"destination": phone}, (phone,)),
        (person_tool, {"destination": passport}, (passport,)),
        (person_tool, {"destination": person + person}, (person,)),
    ):
        with pytest.raises(ExternalDenied):
            runtime._resolve(tool, args, _OWNER, tokens)

    resolved_phone = runtime._resolve(phone_tool, {"destination": phone}, _OWNER, (phone,))
    assert resolved_phone == {"destination": "+79990000000"}
    resolved_person = runtime._resolve(person_tool, {"destination": person}, _OWNER, (person,))
    assert resolved_person == {"destination": "Пётр Иванов"}


def test_wallet_token_field_policy(engine: PrivacyEngine, tmp_path: Path) -> None:
    """Карта похожей длины и комбинации ссылок не принимаются как номер кошелька."""
    wallet = engine.tokenize_value("5987654321098765", category=EntityCategory.WALLET, principal=_OWNER)
    card = engine.tokenize_value("4276123456789012", category=EntityCategory.CARD, principal=_OWNER)
    runtime = DynamicRuntime(_StubGateway(), engine, str(tmp_path / "state.db"))
    wallet_tool = _tool(disclose={"destination": "wallet"})

    for value in (card, wallet + wallet, "1" + wallet):
        assert not permits_tool_token(value, EntityCategory.WALLET)
        with pytest.raises(ExternalDenied):
            runtime._resolve(wallet_tool, {"destination": value}, _OWNER, (wallet, card))

    assert permits_tool_token(wallet, EntityCategory.WALLET)
    resolved = runtime._resolve(wallet_tool, {"destination": wallet}, _OWNER, (wallet,))
    assert resolved == {"destination": "5987654321098765"}


def test_free_text_does_not_expand_nonpayment_tokens(engine: PrivacyEngine) -> None:
    """Свободный ответ не раскрывает неплатёжные токены и показывает платёжные только масками."""
    passport = engine.tokenize_value("1234 567890", category=EntityCategory.PASSPORT, principal=_OWNER)
    card = engine.tokenize_value("4276123456789012", category=EntityCategory.CARD, principal=_OWNER)
    account = engine.tokenize_value("40817810000000000001", category=EntityCategory.ACCOUNT, principal=_OWNER)
    wallet = engine.tokenize_value("5987654321098765", category=EntityCategory.WALLET, principal=_OWNER)
    supervisor = Supervisor(None, privacy_engine=engine)
    try:
        output = supervisor._format_dialog_reply(
            f"Ответ {passport} {card} {account} {wallet}",
            client_id="alice",
            thread_id="dialog",
        )
        assert "567890" not in output and passport not in output
        assert "4276123456789012" not in output and mask_card_number("4276123456789012") in output
        assert "40817810000000000001" not in output and mask_account_number("40817810000000000001") in output
        assert "5987654321098765" not in output and mask_wallet_number("5987654321098765") in output
    finally:
        supervisor.close()
