"""Проверяет динамический маршрут штатного сервиса и привязки подтверждений к каталогу."""

import json
import os
from tests.helpers import pg_support
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from src.agent_runtime.agents.supervisor import execution
from src.agent_runtime.api import server as service
from src.agent_runtime.tools.connectors.runtime import DynamicRuntime
from src.agent_runtime.tools.connectors.gateway import ExternalUncertain
from src.agent_runtime.privacy import PrivacyEngine, PrivacyPrincipal, PrivacyScope
from src.agent_runtime.privacy.models import EntityCategory
from src.common.wire.connector import ExternalTool, WireResult
from tests.agent_runtime.test_agent_runtime_service import _DIALOGS, _result, _signed, issuer as issuer


def _tool(*, write: bool = True, disclose: bool = False) -> ExternalTool:
    """Объявляет новый инструмент с произвольным идентификатором вне статического реестра."""
    schema = {
        "type": "object", "properties": {"message": {"type": "string"}},
        "required": ["message"], "additionalProperties": False,
    }
    return ExternalTool(
        tool_id="test.demo", domain="bank", version=1, description="Проверка",
        effect="write" if write else "read", input_schema=schema, output_schema=schema,
        connection_id="client-bank", provider_id="provider", owners=["alice"], kind="api",
        digest="a" * 64, supports_status=write, supports_cancel=write,
        disclose={"message": "phone"} if disclose else {},
    )


class _Gateway:
    """Имитирует обрыв при первой отправке, сохраняя порядок вызовов без реквизитов."""

    def __init__(self, path: Path, tool: ExternalTool) -> None:
        self.path = path
        self.tool = tool

    def available(self, client_id: str) -> dict:
        assert client_id == "alice"
        return {self.tool.tool_id: self.tool}

    def call(
        self, tool: ExternalTool, *, client_id: str, arguments: dict, operation_id: str,
        method: str = "execute", confirmed: bool = False,
    ) -> WireResult:
        assert tool == self.tool and client_id == "alice"
        assert confirmed == (tool.effect == "write" and method != "get_status")
        if method == "execute":
            assert arguments == {"message": "+79991112233" if tool.disclose else "test"}
        else:
            assert not arguments
        with self.path.open("a") as log:
            log.write(f"{method} {operation_id}\n")
        if tool.effect == "write" and method == "execute":
            raise ExternalUncertain
        return WireResult(
            operation_id=operation_id, status="cancelled" if method == "cancel" else "succeeded",
            data={"message": "Телефон +79991112233"},
        )


class _Model:
    """Использует только предоставленный каталог без внутренних идентификаторов."""

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict) -> str:
        assert "external" in instruction and "external" in str(response_schema)
        assert "alice" not in message and "client-bank" not in message
        tool, = json.loads(message)["tools"]
        return json.dumps({"route": "external", "tool_id": tool["tool_id"], "arguments": {"message": "test"}})


def _execute(**kwargs: object) -> dict:
    """Заменяет платную модель и удалённый провайдер внутри дочернего процесса."""
    path = Path(os.environ["TEST_RUNTIME_STATE"]).with_suffix(".calls")
    with (
        patch.object(execution, "VertexModel", return_value=_Model()),
        patch.object(execution.ExternalGateway, "from_env", return_value=_Gateway(path, _tool())),
    ):
        pg_support.use_worker_state()
        return execution.execute(**kwargs)


@pytest.mark.usefixtures("issuer")
def test_multidomain_summary_uses_external_analytics(tmp_path: Path) -> None:
    """Сводка нескольких доменов доступна через внешний каталог при отключённых симуляциях."""
    tool = _tool(write=False).model_copy(update={"domain": "analytics", "description": "Общая сводка"})
    gateway = _Gateway(tmp_path / "calls", tool)
    with (
        patch.object(execution, "VertexModel", return_value=_Model()),
        patch.object(execution.ExternalGateway, "from_env", return_value=gateway),
    ):
        result = execution.execute(
            client_id="alice", thread_id="summary", message="Покажи сводку по банку и инвестициям",
            approved=None, operation_id=None, draft_hash=None,
        )
    assert result["route"] == "external" and result["status"] == "external_result"
    assert result["external_data"]["tool_id"] == tool.tool_id
    assert gateway.path.read_text().count("execute") == 1


def test_signed_decision_across_restart(issuer: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch) -> None:
    """После неопределённого исхода повторное решение запускает только проверку статуса."""
    monkeypatch.setattr(service, "execute", _execute)
    calls = Path(os.environ["TEST_RUNTIME_STATE"]).with_suffix(".calls")
    with TestClient(service._create_app()) as client:
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        body = json.dumps({"message": "test"}).encode()
        receipt = client.post(path, headers=_signed(issuer, path, "messages:send", body), content=body)
        draft = _result(client, issuer, receipt.json()["task_id"])
        assert draft["status"] == "awaiting_confirmation", draft
        assert not calls.exists()
    refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}
    path = f"{_DIALOGS}/{thread}/decisions"
    body = json.dumps({**refs, "approved": True}).encode()
    for expected in ("operation_uncertain", "operation_completed", "operation_completed"):
        with TestClient(service._create_app()) as client:
            receipt = client.post(path, headers=_signed(issuer, path, "operations:decide", body), content=body)
            result = _result(client, issuer, receipt.json()["task_id"])
            assert result["status"] == expected, result
            assert "79991112233" not in str(result)
    methods = ("execute", "get_status")
    assert calls.read_text().splitlines() == [f"{method} {refs['operation_id']}" for method in methods]


def test_dynamic_privacy_and_revocation(tmp_path: Path) -> None:
    """Отклоняет сырые ПДн, чужой диалог и отозванную версию до отправки."""
    gateway = _Gateway(tmp_path / "calls", _tool(write=False))
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        token = privacy.tokenize_value("+79991112233", category=EntityCategory.PHONE, principal=principal)
        for value in ("+79991112233", token):
            result = runtime.run(
                gateway.tool, arguments={"message": value}, principal=principal, allowed_tokens=(token,),
            )
            assert result["status"] == "operation_rejected"
        assert not gateway.path.exists()
        result = runtime.run(gateway.tool, arguments={"message": "test"}, principal=principal, allowed_tokens=())
        assert result["status"] == "external_result" and "79991112233" not in str(result)
        gateway.tool = _tool(disclose=True)
        result = runtime.run(gateway.tool, arguments={"message": token}, principal=principal, allowed_tokens=(token,))
        assert result["status"] == "awaiting_confirmation", result
        refs = {name: result["confirmation"][name] for name in ("operation_id", "draft_hash")}
        with pytest.raises(PermissionError):
            runtime.resume(**refs, principal=PrivacyPrincipal("alice", PrivacyScope.DIALOG, "other"), approved=True)
        gateway.tool = gateway.tool.model_copy(update={"digest": "b" * 64, "version": 2})
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_rejected"
        assert len(gateway.path.read_text().splitlines()) == 1
        assert b"79991112233" not in pg_support.dump_bytes(tmp_path / "state.db")


def test_confirmed_cancel_and_disclosure(tmp_path: Path) -> None:
    """Отмена требует собственного решения и привязана к уже отправленной операции."""
    gateway = _Gateway(tmp_path / "calls", _tool(disclose=True))
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        token = privacy.tokenize_value("+79991112233", category=EntityCategory.PHONE, principal=principal)
        draft = runtime.run(gateway.tool, arguments={"message": token}, principal=principal, allowed_tokens=(token,))
        refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}
        cancel = {"arguments": {}, "cancel_operation_id": refs["operation_id"], "allowed_tokens": ()}
        assert runtime.run(gateway.tool, principal=principal, **cancel)["status"] == "operation_rejected"
        wrong = {**refs, "draft_hash": "0" * 64}
        assert runtime.resume(**wrong, principal=principal, approved=True)["status"] == "operation_rejected"
        assert not gateway.path.exists()
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
        cancellation = runtime.run(gateway.tool, principal=principal, **cancel)
        assert cancellation["status"] == "awaiting_confirmation"
        cancel_refs = {name: cancellation["confirmation"][name] for name in ("operation_id", "draft_hash")}
        assert cancel_refs["operation_id"] != refs["operation_id"]
        for _ in range(2):
            assert runtime.resume(**cancel_refs, principal=principal, approved=True)["status"] == "operation_cancelled"
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_cancelled"
        assert runtime.run(gateway.tool, principal=principal, **cancel)["status"] == "operation_rejected"
        methods = ("execute", "cancel")
        assert gateway.path.read_text().splitlines() == [f"{method} {refs['operation_id']}" for method in methods]


@pytest.mark.parametrize("interrupted", [False, True])
def test_cancel_after_execution_preserves_original_result(tmp_path: Path, interrupted: bool) -> None:
    """Успех исходной операции при отмене не превращает саму отмену в успешную."""
    gateway = _Gateway(tmp_path / "calls", _tool())
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        draft = runtime.run(gateway.tool, arguments={"message": "test"}, principal=principal, allowed_tokens=())
        refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}
        assert runtime.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
        cancellation = runtime.run(
            gateway.tool, principal=principal, arguments={}, allowed_tokens=(),
            cancel_operation_id=refs["operation_id"],
        )
        cancel_refs = {name: cancellation["confirmation"][name] for name in ("operation_id", "draft_hash")}
        reply = WireResult(operation_id=refs["operation_id"], status="succeeded", data={"message": "paid"})
        responses = [ExternalUncertain(), reply] if interrupted else [reply]
        with patch.object(gateway, "call", side_effect=responses) as call:
            if interrupted:
                pending = runtime.resume(**cancel_refs, principal=principal, approved=True)
                assert pending["status"] == "operation_uncertain"
            for _ in range(2):
                result = runtime.resume(**cancel_refs, principal=principal, approved=True)
                assert result["status"] == "operation_rejected"
                assert not result["external_data"]["data"]
                original = runtime.resume(**refs, principal=principal, approved=True)
                assert original["status"] == "operation_completed"
                assert original["external_data"]["data"] == {"message": "paid"}
            methods = [invocation.kwargs["method"] for invocation in call.call_args_list]
            assert methods == (["cancel", "get_status"] if interrupted else ["cancel"])


@pytest.mark.parametrize("race", ["none", "sending", "completed"])
def test_catalog_failure_during_approval(tmp_path: Path, race: str) -> None:
    """При недоступном каталоге сохраняет отказ либо учитывает конкурирующее решение."""
    gateway = _Gateway(tmp_path / "calls", _tool())
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "thread")
    with PrivacyEngine.for_runtime() as privacy:
        path = str(tmp_path / "state.db")
        runtime = DynamicRuntime(gateway, privacy, path)
        concurrent = DynamicRuntime(gateway, privacy, path)
        draft = runtime.run(gateway.tool, arguments={"message": "test"}, principal=principal, allowed_tokens=())
        refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}

        def unavailable(client_id: str) -> dict:
            if race != "none":
                assert concurrent.resume(**refs, principal=principal, approved=True)["status"] == "operation_uncertain"
            if race == "completed":
                assert concurrent.resume(**refs, principal=principal, approved=True)["status"] == "operation_completed"
            return {}

        with patch.object(runtime, "available", side_effect=unavailable):
            result = runtime.resume(**refs, principal=principal, approved=True)
        expected = {"none": "operation_rejected", "sending": "operation_uncertain", "completed": "operation_completed"}
        assert result["status"] == expected[race]
        replay = concurrent.resume(**refs, principal=principal, approved=True)
        if race == "none":
            assert result == replay and not gateway.path.exists()
        else:
            assert replay["status"] == "operation_completed"
            assert gateway.path.read_text().count("execute") == 1
