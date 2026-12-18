"""Проверяет выходной пакет каждой штатной схемы на последней границе перед LiteLLM."""

import json
from types import SimpleNamespace
from typing import Any

import pytest

from src.agent_runtime.analytics import graph as analytics
from src.agent_runtime.bank import graph as bank
from src.agent_runtime.digital import author
from src.agent_runtime.digital import graph as digital
from src.agent_runtime.instructions import SUPERVISOR_INSTRUCTION
from src.agent_runtime.invest import graph as invest
from src.agent_runtime.privacy import PrivacyEngine, PrivacyEgressViolationError, PrivacyPrincipal, PrivacyScope
from src.agent_runtime.shared import vertex


@pytest.mark.parametrize(
    ("instruction", "schema"),
    [
        (SUPERVISOR_INSTRUCTION, vertex._default_route_schema()),
        (bank.BANK_AGENT_INSTRUCTION, bank.BANK_INTENT_JSON_SCHEMA),
        (digital.DIGITAL_INSTRUCTION, digital._INTENT_SCHEMA),
        (author.DIGITAL_AUTHOR_INSTRUCTION, author._AUTHOR_RESPONSE_SCHEMA),
        (invest.INVEST_INSTRUCTION, invest._INTENT_SCHEMA),
        (analytics.ANALYTICS_INTENT_INSTRUCTION, analytics.ANALYTICS_INTENT_JSON_SCHEMA),
    ],
    ids=["supervisor", "bank", "digital", "contract", "invest", "analytics"],
)
def test_outgoing_sdk_payload(
    instruction: str, schema: dict[str, Any], monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверяет реальный формат пакета и отказ до отправки необработанных данных."""
    packets: list[dict[str, Any]] = []

    def capture(**kwargs: Any) -> SimpleNamespace:
        """Сохраняет только модельные поля без объекта сетевого клиента."""
        packets.append({"messages": kwargs["messages"], "extra_body": kwargs["extra_body"]})
        reply = SimpleNamespace(role="assistant", content="{}", tool_calls=None)
        return SimpleNamespace(choices=[SimpleNamespace(finish_reason="stop", message=reply)])

    for name in vertex._VERTEX_OVERRIDES:
        monkeypatch.delenv(name, raising=False)
    model = vertex.VertexModel(vertex.VertexModelConfig(project="sandbox", model="vertex_ai/gemini-test"))
    monkeypatch.setattr(model._sdk, "completion", capture)
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "dialog")
    engine = PrivacyEngine.for_runtime()
    raw = "Счёт 40817810000000000001, телефон +7 999 123-45-67, почта synthetic@example.org"
    try:
        safe = engine.depersonalize_text(raw, principal=principal).text
        with engine.use_principal(principal):
            model.generate_structured(instruction, safe, response_schema=schema)
            with pytest.raises(PrivacyEgressViolationError):
                model.generate_structured(instruction, raw, response_schema=schema)
        assert len(packets) == 1
        packet = packets[0]
        assert packet["messages"] == [{"role": "user", "content": safe}]
        assert packet["extra_body"]["systemInstruction"]["parts"] == [{"text": instruction}]
        assert packet["extra_body"]["generationConfig"]["responseJsonSchema"] == schema
        wire = json.dumps(packet, ensure_ascii=False)
        for value in ("40817810000000000001", "123-45-67", "synthetic@example.org"):
            assert value not in wire
    finally:
        engine.close()
