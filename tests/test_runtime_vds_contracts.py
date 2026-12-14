"""Регрессионные тесты контрактов рантайма агента перед деплоем на VDS."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import google.auth
import httpx
import pytest

import src.agent_runtime as agent_runtime
from src.agent_runtime import (
    AnalyticsAccessDenied,
    AnalyticsResult,
    AnalyticsRuntime,
    AnalyticsStore,
    BankAccount,
    DigitalAdapterCapabilities,
    DigitalRuntime,
    DigitalStore,
    InvestRuntime,
    InvestStore,
    ModelCallError,
    SqliteBankOperationStore,
    SqliteCheckpointSaver,
    Supervisor,
)
from src.agent_runtime.analytics.models import ReadOnlyAnalyticsInvestAdapter
from src.agent_runtime.shared import sqlite_utils
from src.agent_runtime.shared.vertex import _TIMEOUT_SECONDS as VERTEX_TIMEOUT_SECONDS
from src.agent_runtime.shared.vertex import VertexModel, VertexModelConfig

_ORIG_HTTPX_CLIENT = httpx.Client


def _patch_httpx_transport(monkeypatch: pytest.MonkeyPatch, module: Any, handler: Any) -> None:
    """Подменяет ``httpx.Client`` в модуле адаптера на ``MockTransport`` с проверкой флагов безопасности."""

    def _client_factory(*args: Any, **kwargs: Any) -> httpx.Client:
        """Создаёт клиент поверх обработчика, запрещая редиректы и env-прокси."""
        assert kwargs.get("follow_redirects") is False
        assert kwargs.get("trust_env") is False
        kwargs["transport"] = httpx.MockTransport(handler)
        return _ORIG_HTTPX_CLIENT(*args, **kwargs)

    monkeypatch.setattr(module.httpx, "Client", _client_factory)



def test_vertex_model_uses_direct_google_endpoint_and_adc(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет реальный запрос LiteLLM к Vertex AI и отключение маршрута через прежний шлюз."""
    import src.agent_runtime.shared.vertex as vertex_mod

    project = "supervisor-contract-test"
    assert VERTEX_TIMEOUT_SECONDS >= 150.0
    monkeypatch.setenv("VERTEX_PROJECT", project)
    monkeypatch.delenv("MAIN_MODEL_NAME", raising=False)
    monkeypatch.setenv("VERTEX_LOCATION", "global")
    monkeypatch.setenv("VERTEX_BASE_URL", "https://old-worker.example.test")
    credentials = MagicMock(token="test-adc-token", expired=False)
    monkeypatch.setattr(google.auth, "default", lambda scopes: (credentials, project))

    config = VertexModelConfig.from_env()
    assert config.model == "vertex_ai/gemini-4-neon"
    model = VertexModel(config)
    captured: list[httpx.Request] = []

    def send(request: httpx.Request) -> httpx.Response:
        """Сохраняет сформированный SDK запрос и возвращает фиктивный ответ модели."""
        captured.append(request)
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "finishReason": "STOP",
                        "content": {"role": "model", "parts": [{"text": '{"route":"answer","text":"Готово."}'}]},
                    }
                ],
                "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 10, "totalTokenCount": 20},
            },
        )

    _patch_httpx_transport(monkeypatch, vertex_mod, send)
    assert model.generate("Инструкция", "Привет") == '{"route":"answer","text":"Готово."}'
    assert len(captured) == 1
    request = captured[0]
    assert request.url.host == "aiplatform.googleapis.com"
    assert request.url.path == (
        f"/v1/projects/{project}/locations/global/publishers/google/models/gemini-4-neon:generateContent"
    )
    assert request.headers["authorization"] == "Bearer test-adc-token"
    assert "x-gateway-secret" not in request.headers
    payload = json.loads(request.content)
    assert payload["systemInstruction"] == {"parts": [{"text": "Инструкция"}]}
    assert payload["contents"] == [{"role": "user", "parts": [{"text": "Привет"}]}]
    assert payload["generationConfig"]["responseMimeType"] == "application/json"
    assert payload["generationConfig"]["responseJsonSchema"]["required"] == ["route"]
    assert payload["generationConfig"]["maxOutputTokens"] == 1024

    monkeypatch.setenv("VERTEXAI_API_BASE", "https://override.example.test")
    with pytest.raises(ModelCallError):
        model.generate("Инструкция", "Привет")
    assert len(captured) == 1


def test_agent_runtime_exports_analytics_and_formats_instruments() -> None:
    """Проверяет публичный экспорт аналитики и чтение ключа ``instruments``/``instrument``."""
    assert AnalyticsRuntime is agent_runtime.AnalyticsRuntime
    assert AnalyticsStore is agent_runtime.AnalyticsStore
    assert AnalyticsResult is agent_runtime.AnalyticsResult
    assert AnalyticsAccessDenied is agent_runtime.AnalyticsAccessDenied

    class _DummyClient:
        connection_id = "invest-conn-1"

        def get_portfolio(self, client_id: str) -> dict[str, list[dict[str, Any]]]:
            """Возвращает пустой портфель."""
            return {"deposits": [], "savings_accounts": [], "broker_accounts": []}

    class _DummyInvestStore:
        def list_strategies(self, client_id: str) -> list[dict[str, Any]]:
            """Возвращает стратегии с полем ``instruments`` и запасным полем ``instrument``."""
            return [
                {
                    "strategy_id": "s-list",
                    "version": 1,
                    "status": "active",
                    "instruments": ["SBER", "GAZP"],
                    "budget": "1000.00",
                },
                {
                    "strategy_id": "s-legacy",
                    "version": 2,
                    "status": "draft",
                    "instrument": "LKOH",
                    "budget": "500.00",
                },
            ]

        def list_orders(self, client_id: str) -> list[dict[str, Any]]:
            """Возвращает пустой список ордеров."""
            return []

    adapter = ReadOnlyAnalyticsInvestAdapter(_DummyClient(), invest_store=_DummyInvestStore())
    state = adapter.get_local_state("client-1")
    assert [row["instrument"] for row in state["strategies"]] == ["SBER, GAZP", "LKOH"]


def test_supervisor_syncs_invest_digital_analytics_checkpoints_and_reconcile_lock(tmp_path: Path) -> None:
    """Проверяет синхронизацию checkpointer для invest/digital/analytics и реентерабельную блокировку."""

    class _RouteModel:
        """Маршрутизирует запрос в заданную ветку."""

        def __init__(self, route: str) -> None:
            self._route = route

        def generate(self, _instruction: str, _message: str) -> str:
            """Возвращает решение маршрутизатора."""
            return json.dumps({"route": self._route})

    class _InvestServiceStub:
        connection_id = "invest-stub-1"

        def get_portfolio(self, _cid: str) -> dict[str, list[dict[str, Any]]]:
            """Возвращает пустой портфель."""
            return {"deposits": [], "savings_accounts": [], "broker_accounts": []}

        def get_funding_accounts(self, client_id: str) -> list[dict[str, Any]]:
            """Возвращает активный рублёвый счёт финансирования."""
            return [{"id": "acc-1", "client_id": client_id, "status": "active", "balance": "5000.00", "currency": "RUB"}]

        def get_product_terms(self) -> dict[str, Any]:
            """Возвращает фиксированные ставки продуктов."""
            return {"deposit_rates": {"6": "15.00"}, "savings_account_rate": "10.00"}

        def get_strategies(self) -> list[dict[str, Any]]:
            """Возвращает пустой список стратегий."""
            return []

        def execute(self, operation: Any) -> dict[str, Any]:
            """Возвращает подтверждённый результат открытия вклада."""
            return {"deposit_id": "dep-1", "status": "active", "returned_amount": "0.00", "receipt_id": "r-1"}

        def reconcile(self, operation: Any) -> dict[str, Any] | None:
            """Запрещает потенциальный повтор операции с погашенной привязкой."""
            raise AssertionError("Ожидалось только чтение исходной квитанции")

        def read_receipt(self, operation: Any) -> dict[str, Any] | None:
            """Возвращает подтверждённый результат при сверке."""
            return {"deposit_id": "dep-1", "status": "active", "receipt_id": "r-1"}

    class _InvestModelStub:
        def generate_structured(self, _inst: str, _message: str, *, response_schema: dict[str, Any]) -> str:
            """Готовит черновик открытия вклада."""
            return json.dumps(
                {
                    "action": "open_deposit",
                    "bank_account_id": "acc-1",
                    "amount": "1000.00",
                    "term_months": 6,
                }
            )

    class _DigitalServiceStub:
        connection_id = "digital-stub-1"
        capabilities = DigitalAdapterCapabilities()

        def get_wallet(self, client_id: str) -> dict[str, Any]:
            """Возвращает активный кошелёк."""
            return {
                "id": "w-1",
                "client_id": client_id,
                "wallet_number": "5000000000000001",
                "balance": "1000.00",
                "frozen_balance": "0.00",
                "status": "active",
            }

        def lookup_wallet(self, identifier: str) -> dict[str, Any]:
            """Возвращает кошелёк получателя."""
            return {"id": identifier, "wallet_number": "5000000000000002", "status": "active"}

        def get_transactions(self, _wid: str) -> list[dict[str, Any]]:
            """Возвращает пустую историю операций."""
            return []

        def get_contracts(self, _wid: str) -> list[dict[str, Any]]:
            """Возвращает пустой список контрактов."""
            return []

        def get_contract_status(self, _cid: str, _wid: str) -> dict[str, Any]:
            """Возвращает пустой статус контракта."""
            return {"status": "active"}

        def execute(self, _op: Any) -> dict[str, Any]:
            """Возвращает результат перевода."""
            return {"transaction_id": "dtx-1", "status": "completed", "receipt_id": "dr-1"}

        def reconcile(self, _op: Any) -> dict[str, Any] | None:
            """Возвращает подтверждение при сверке."""
            return {"transaction_id": "dtx-1", "status": "completed", "receipt_id": "dr-1"}

    class _DigitalModelStub:
        def generate_structured(self, _inst: str, _message: str, *, response_schema: dict[str, Any]) -> str:
            """Готовит простой перевод цифровых рублей."""
            return json.dumps(
                {"action": "transfer", "receiver_identifier": "w-2", "amount": "100.00"}
            )

    class _DigitalAuthorStub:
        def compose(self, _conditions: dict[str, Any], _caps: tuple[str, ...]) -> dict[str, Any]:
            """Заглушка автора контрактов."""
            return {}

    class _AnalyticsBankStub:
        connection_id = "bank-an-1"

        def get_accounts(self, client_id: str) -> list[BankAccount]:
            """Возвращает один счёт с остатком."""
            return [
                BankAccount(
                    id="acc-1",
                    client_id=client_id,
                    account_number="40817810000000000001",
                    balance=Decimal("500.00"),
                    currency="RUB",
                    tariff_id="tariff-1",
                    status="active",
                )
            ]

        def get_transactions(self, _account_id: str) -> list[Any]:
            """Возвращает пустую выписку."""
            return []

    db_path = tmp_path / "sup_state.sqlite3"
    cp = SqliteCheckpointSaver(db_path)
    inv_store = InvestStore(db_path)
    dig_store = DigitalStore(db_path)
    an_store = AnalyticsStore(db_path)
    try:
        invest_rt = InvestRuntime(_InvestServiceStub(), inv_store, _InvestModelStub())
        sup_inv = Supervisor(_RouteModel("invest"), invest_runtime=invest_rt, checkpointer=cp)
        paused_inv = sup_inv.run("Открой вклад", client_id="cl-1", thread_id="t-inv")
        assert paused_inv.status == "awaiting_confirmation"
        op_id = paused_inv.confirmation["operation_id"]
        done_inv = sup_inv.resume(
            thread_id="t-inv",
            client_id="cl-1",
            approved=True,
            operation_id=op_id,
            draft_hash=paused_inv.confirmation["draft_hash"],
        )
        assert done_inv.status == "operation_completed"
        snap_inv = sup_inv._graph.get_state({"configurable": {"thread_id": "t-inv"}}).values["result_payload"]
        assert snap_inv["status"] == "operation_completed"

        # Имитируем незавершённую операцию и проверяем reconcile_operation с блокировкой + обновлением checkpointer.
        inv_store.finish(op_id, ("completed",), "uncertain")
        reconciled = sup_inv.reconcile_operation(operation_id=op_id, client_id="cl-1")
        assert reconciled.status == "operation_completed"
        snap_rec = sup_inv._graph.get_state({"configurable": {"thread_id": "t-inv"}}).values["result_payload"]
        assert snap_rec["status"] == "operation_completed"

        # Вложенный reconcile_operation внутри захваченной файловой блокировки того же thread_id не блокируется (RLock).
        with sup_inv._acquire_thread_lock("t-inv"):
            nested_rec = sup_inv.reconcile_operation(operation_id=op_id, client_id="cl-1")
            assert nested_rec.status == "operation_completed"

        dig_rt = DigitalRuntime(_DigitalServiceStub(), dig_store, _DigitalModelStub(), author=_DigitalAuthorStub())
        sup_dig = Supervisor(_RouteModel("digital"), digital_runtime=dig_rt, checkpointer=cp)
        paused_dig = sup_dig.run("Переведи цифровой рубль", client_id="cl-1", thread_id="t-dig")
        assert paused_dig.status == "awaiting_confirmation"
        done_dig = sup_dig.resume(
            thread_id="t-dig",
            client_id="cl-1",
            approved=True,
            operation_id=paused_dig.confirmation["operation_id"],
            draft_hash=paused_dig.confirmation["draft_hash"],
        )
        assert done_dig.status == "operation_completed"
        snap_dig = sup_dig._graph.get_state({"configurable": {"thread_id": "t-dig"}}).values["result_payload"]
        assert snap_dig["status"] == "operation_completed"

        an_rt = AnalyticsRuntime(an_store, bank_reader=_AnalyticsBankStub())
        sup_an = Supervisor(_RouteModel("analytics"), analytics_runtime=an_rt, checkpointer=cp)
        an_res = sup_an.run("Покажи сводку", client_id="cl-1", thread_id="t-an")
        assert an_res.analytics_data is not None
        snap_an = sup_an._graph.get_state({"configurable": {"thread_id": "t-an"}}).values["result_payload"]
        assert snap_an["analytics_data"] == an_res.analytics_data
    finally:
        an_store.close()
        dig_store.close()
        inv_store.close()
        cp.close()


def test_invest_store_restricts_sqlite_wal_files_and_digital_store_guards_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Проверяет повторное ограничение прав WAL в ``InvestStore`` и защиту владельца ``DigitalStore``."""
    restricted_paths: list[Path] = []
    orig_restrict = sqlite_utils._restrict_sqlite_files

    def _spy_restrict(path: Path | None) -> None:
        """Считает вызовы ограничения прав SQLite и делегирует штатной функции."""
        if path is not None:
            restricted_paths.append(path)
        orig_restrict(path)

    monkeypatch.setattr(sqlite_utils, "_restrict_sqlite_files", _spy_restrict)
    inv_path = tmp_path / "invest.sqlite"
    inv_store = InvestStore(inv_path)
    initial_calls = len(restricted_paths)
    with inv_store.transaction() as db:
        db.execute("SELECT 1").fetchone()
    after_tx_calls = len(restricted_paths)
    inv_store.close()
    assert initial_calls >= 1
    assert after_tx_calls > initial_calls
    assert len(restricted_paths) > after_tx_calls

    dig_store = DigitalStore(tmp_path / "digital.sqlite")
    try:
        dig_store.save_dialog_context("th-owner-1", "client-a", {"step": "amount"})
        dig_store.save_dialog_context("th-owner-1", "client-a", {"step": "confirm"})
        with pytest.raises(PermissionError):
            dig_store.save_dialog_context("th-owner-1", "client-b", {"step": "hijack"})
        assert dig_store.get_dialog_context("th-owner-1", "client-a") == {"step": "confirm"}
    finally:
        dig_store.close()


def test_supervisor_analytics_clears_active_op_and_reconcile_guards_newer_drafts(
    tmp_path: Path,
) -> None:
    """Проверяет сброс active_operation_id в аналитике и защиту новых черновиков при сверке."""
    db_path = tmp_path / "sup_guards.sqlite"
    cp = SqliteCheckpointSaver(db_path)
    op_store = SqliteBankOperationStore(db_path)
    try:
        # 1. Завершённая банковская операция -> аналитика -> resume не цепляет старый active_operation_id
        class _SwitchModel:
            def __init__(self) -> None:
                self.route = "bank"

            def generate(self, _inst: str, _msg: str) -> str:
                return json.dumps({"route": self.route})

        class _BankSpy:
            def __init__(self) -> None:
                self.transfers = 0

            def get_accounts(self, client_id: str) -> list[dict[str, Any]]:
                return [{"id": "acc-1", "client_id": client_id, "status": "active", "balance": "500.00", "currency": "RUB"}]

            def transfer(self, **kwargs: Any) -> dict[str, Any]:
                self.transfers += 1
                return {"status": "success", "transaction_id": "tx-1", "receipt_id": "rc-1"}

            def get_transfer_status(self, **kwargs: Any) -> None:
                return None

        from tests.test_agent_runtime_bank import FakeBankService, StubBankModel

        bank = FakeBankService()
        model = _SwitchModel()
        an_store = AnalyticsStore(db_path)

        class _AnalyticsStub:
            def matches_multidomain_summary(self, _msg: str) -> bool:
                return False

            def can_continue(self, _msg: str, **_kwargs: Any) -> bool:
                return False

            def run(self, _msg: str, *, client_id: str, thread_id: str) -> AnalyticsResult:
                return AnalyticsResult(status="completed", message="Аналитика готова", thread_id=thread_id, data={"ok": True})

        sup = Supervisor(
            model,
            bank_service=bank,
            bank_model=StubBankModel(
                '{"action":"transfer","account_id":"acc-1","transfer_type":"phone","destination":"c2","amount":"10.00"}'
            ),
            analytics_runtime=_AnalyticsStub(),  # type: ignore[arg-type]
            checkpointer=cp,
            operation_store=op_store,
        )
        paused = sup.run("Переведи 10", client_id="client-1", thread_id="t-stale-op")
        assert paused.status == "awaiting_confirmation"
        op_id = paused.confirmation["operation_id"]
        done = sup.resume(thread_id="t-stale-op", client_id="client-1", approved=True, operation_id=op_id)
        assert done.status == "operation_completed"

        model.route = "analytics"
        an_res = sup.run("Покажи статистику", client_id="client-1", thread_id="t-stale-op")
        assert an_res.route == "analytics"
        snap_after_an = sup._graph.get_state({"configurable": {"thread_id": "t-stale-op"}})
        assert snap_after_an.values.get("active_operation_id") is None

        after_resume = sup.resume(thread_id="t-stale-op", client_id="client-1", approved=True)
        assert after_resume.route == "analytics"

        # 2. Сверка старой uncertain-операции не перезаписывает checkpoint нового черновика и работает без _store
        dig_store = DigitalStore(db_path)
        from src.agent_runtime.digital.models import DigitalOperation

        old_op_id = "op-old-uncertain"
        new_op_id = "op-new-draft"
        t_shared = "t-shared-draft"
        old_op = DigitalOperation(
            operation_id=old_op_id,
            thread_id=t_shared,
            client_id="client-1",
            action="transfer",
            connection_id="dig-1",
            draft_hash="1" * 64,
            contract_hash="2" * 64,
            details={"wallet_id": "w1"},
            status="uncertain",
            prepared_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(minutes=10),
        )
        new_op = DigitalOperation(
            operation_id=new_op_id,
            thread_id=t_shared,
            client_id="client-1",
            action="transfer",
            connection_id="dig-1",
            draft_hash="3" * 64,
            contract_hash="4" * 64,
            details={"wallet_id": "w1"},
            status="draft",
            prepared_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(minutes=10),
        )
        dig_store.save_draft(new_op)

        custom_events: list[str] = []

        class _CustomDigitalNoStore:
            # Намеренно без _store, но с operation_thread_id
            def operation_owner(self, op_id_arg: str) -> str | None:
                if op_id_arg == old_op_id:
                    return "client-1"
                return None

            def operation_thread_id(self, op_id_arg: str) -> str | None:
                return t_shared if op_id_arg == old_op_id else None

            def has_draft_or_expire(self, tid: str, *, client_id: str) -> bool:
                return tid == t_shared and client_id == "client-1"

            def has_operation(self, tid: str, *, client_id: str, draft_hash: str) -> bool:
                return tid == t_shared and client_id == "client-1" and draft_hash == new_op.draft_hash

            def cancel_pending(self, *_args: Any, **_kwargs: Any) -> bool:
                return False

            def reconcile_operation(self, op_id_arg: str, *, client_id: str) -> dict[str, Any]:
                custom_events.append(f"reconciled:{op_id_arg}")
                return {
                    "status": "operation_completed",
                    "message": "Старая операция завершена.",
                    "thread_id": t_shared,
                    "digital_data": {"operation_id": op_id_arg},
                }

        _ = old_op
        sup_custom = Supervisor(
            _SwitchModel(),
            bank_service=bank,
            bank_model=StubBankModel(
                '{"action":"transfer","account_id":"acc-1","transfer_type":"phone","destination":"c2","amount":"5.00"}'
            ),
            digital_runtime=_CustomDigitalNoStore(),  # type: ignore[arg-type]
            checkpointer=cp,
            operation_store=op_store,
        )
        # Создаём активный interrupt в t_shared для банковского нового черновика op2_bank
        model_bank = _SwitchModel()
        sup_custom._model = model_bank
        paused_b2 = sup_custom.run("Переведи 5", client_id="client-1", thread_id=t_shared)
        assert paused_b2.status == "awaiting_confirmation"
        bank_draft_id = paused_b2.confirmation["operation_id"]

        rec_out = sup_custom.reconcile_operation(operation_id=old_op_id, client_id="client-1")
        assert rec_out.status == "operation_completed"
        assert custom_events == [f"reconciled:{old_op_id}"]
        # Interrupt нового черновика в t_shared не затёрт!
        snap_t = sup_custom._graph.get_state({"configurable": {"thread_id": t_shared}})
        assert snap_t.interrupts
        res_b2 = sup_custom.resume(
            thread_id=t_shared, client_id="client-1", approved=True, operation_id=bank_draft_id
        )
        assert res_b2.status == "operation_completed"
    finally:
        an_store_close = getattr(locals().get("an_store"), "close", None)
        if callable(an_store_close):
            an_store_close()
        dig_store_close = getattr(locals().get("dig_store"), "close", None)
        if callable(dig_store_close):
            dig_store_close()
        op_store.close()
        cp.close()


def test_supervisor_reconcile_digital_and_invest_clears_stale_bank_active_operation_id(
    tmp_path: Path,
) -> None:
    """Проверяет сброс устаревшего bank active_operation_id при сверке веток digital и invest."""
    from src.agent_runtime.digital.models import DigitalUncertainError
    from src.agent_runtime.invest.models import InvestUncertainError
    from tests.test_agent_runtime_bank import FakeBankService, StubBankModel

    db_path = tmp_path / "sup_reconcile_clear.sqlite"
    cp = SqliteCheckpointSaver(db_path)
    op_store = SqliteBankOperationStore(db_path)
    dig_store = DigitalStore(db_path)
    inv_store = InvestStore(db_path)
    try:
        class _RouteModel:
            def __init__(self, route: str = "bank") -> None:
                self.route = route

            def generate(self, _inst: str, _msg: str) -> str:
                return json.dumps({"route": self.route})

        class _DigitalServiceStub:
            connection_id = "dig-rec-1"
            capabilities = DigitalAdapterCapabilities()

            def __init__(self) -> None:
                self.fail_execute = True

            def get_wallet(self, client_id: str) -> dict[str, Any]:
                return {
                    "id": "w-1",
                    "client_id": client_id,
                    "wallet_number": "5000000000000001",
                    "balance": "1000.00",
                    "frozen_balance": "0.00",
                    "status": "active",
                }

            def lookup_wallet(self, identifier: str) -> dict[str, Any]:
                return {"id": identifier, "wallet_number": "5000000000000002", "status": "active"}

            def get_transactions(self, _wid: str) -> list[dict[str, Any]]:
                return []

            def get_contracts(self, _wid: str) -> list[dict[str, Any]]:
                return []

            def get_contract_status(self, _cid: str, _wid: str) -> dict[str, Any]:
                return {"status": "active"}

            def execute(self, _op: Any) -> dict[str, Any]:
                if self.fail_execute:
                    raise DigitalUncertainError("Таймаут цифрового рубля")
                return {"transaction_id": "dtx-rec-1", "status": "completed", "receipt_id": "dr-rec-1"}

            def reconcile(self, _op: Any) -> dict[str, Any] | None:
                return {"transaction_id": "dtx-rec-1", "status": "completed", "receipt_id": "dr-rec-1"}

        class _DigitalModelStub:
            def generate_structured(self, _inst: str, _message: str, *, response_schema: dict[str, Any]) -> str:
                return json.dumps({"action": "transfer", "receiver_identifier": "w-2", "amount": "50.00"})

        class _DigitalAuthorStub:
            def compose(self, _conditions: dict[str, Any], _caps: tuple[str, ...]) -> dict[str, Any]:
                return {}

        class _InvestServiceStub:
            connection_id = "inv-rec-1"

            def __init__(self) -> None:
                self.fail_execute = True

            def get_portfolio(self, _cid: str) -> dict[str, list[dict[str, Any]]]:
                return {"deposits": [], "savings_accounts": [], "broker_accounts": []}

            def get_funding_accounts(self, client_id: str) -> list[dict[str, Any]]:
                return [{"id": "acc-1", "client_id": client_id, "status": "active", "balance": "5000.00", "currency": "RUB"}]

            def get_product_terms(self) -> dict[str, Any]:
                return {"deposit_rates": {"6": "15.00"}, "savings_account_rate": "10.00"}

            def get_strategies(self) -> list[dict[str, Any]]:
                return []

            def execute(self, _op: Any) -> dict[str, Any]:
                if self.fail_execute:
                    raise InvestUncertainError("Таймаут инвестиций")
                return {"deposit_id": "dep-rec-1", "status": "active", "returned_amount": "0.00", "receipt_id": "ir-1"}

            def reconcile(self, _op: Any) -> dict[str, Any] | None:
                return {"deposit_id": "dep-rec-1", "status": "active", "receipt_id": "ir-1"}

        class _InvestModelStub:
            def generate_structured(self, _inst: str, _message: str, *, response_schema: dict[str, Any]) -> str:
                return json.dumps(
                    {
                        "action": "open_deposit",
                        "bank_account_id": "acc-1",
                        "amount": "1000.00",
                        "term_months": 6,
                    }
                )

        bank = FakeBankService()
        dig_rt = DigitalRuntime(_DigitalServiceStub(), dig_store, _DigitalModelStub(), author=_DigitalAuthorStub())
        inv_rt = InvestRuntime(_InvestServiceStub(), inv_store, _InvestModelStub())
        model = _RouteModel("digital")
        sup = Supervisor(
            model,
            bank_service=bank,
            bank_model=StubBankModel(
                '{"action":"transfer","account_id":"acc-1","transfer_type":"phone","destination":"c2","amount":"10.00"}'
            ),
            digital_runtime=dig_rt,
            invest_runtime=inv_rt,
            checkpointer=cp,
            operation_store=op_store,
        )

        # 1. Ветка digital: digital uncertain в потоке t_dig -> bank completed в t_dig -> reconcile(digital) -> resume
        t_dig = "t-bank-then-dig-rec"
        p_dig = sup.run("Переведи цифровой рубль", client_id="client-1", thread_id=t_dig)
        assert p_dig.status == "awaiting_confirmation"
        dig_op_id = p_dig.confirmation["operation_id"]
        unc_dig = sup.resume(
            thread_id=t_dig,
            client_id="client-1",
            approved=True,
            operation_id=dig_op_id,
            draft_hash=p_dig.confirmation["draft_hash"],
        )
        assert unc_dig.status == "operation_uncertain"

        model.route = "bank"
        p_bank_dig = sup.run("Переведи 10", client_id="client-1", thread_id=t_dig)
        assert p_bank_dig.status == "awaiting_confirmation"
        done_bank_dig = sup.resume(
            thread_id=t_dig,
            client_id="client-1",
            approved=True,
            operation_id=p_bank_dig.confirmation["operation_id"],
        )
        assert done_bank_dig.status == "operation_completed"
        assert sup._graph.get_state({"configurable": {"thread_id": t_dig}}).values.get("active_operation_id") == (
            p_bank_dig.confirmation["operation_id"]
        )

        rec_dig = sup.reconcile_operation(operation_id=dig_op_id, client_id="client-1")
        assert rec_dig.status == "operation_completed"
        assert rec_dig.route == "digital"
        assert sup._graph.get_state({"configurable": {"thread_id": t_dig}}).values.get("active_operation_id") is None

        resumed_after_dig = sup.resume(thread_id=t_dig, client_id="client-1", approved=True)
        assert resumed_after_dig.route == "digital"
        assert resumed_after_dig.status == "operation_completed"

        # 2. Ветка invest: invest uncertain в потоке t_inv -> bank completed в t_inv -> reconcile(invest) -> resume
        t_inv = "t-bank-then-inv-rec"
        model.route = "invest"
        p_inv = sup.run("Открой вклад", client_id="client-1", thread_id=t_inv)
        assert p_inv.status == "awaiting_confirmation"
        inv_op_id = p_inv.confirmation["operation_id"]
        unc_inv = sup.resume(
            thread_id=t_inv,
            client_id="client-1",
            approved=True,
            operation_id=inv_op_id,
            draft_hash=p_inv.confirmation["draft_hash"],
        )
        assert unc_inv.status == "operation_uncertain"

        model.route = "bank"
        p_bank_inv = sup.run("Переведи 10", client_id="client-1", thread_id=t_inv)
        assert p_bank_inv.status == "awaiting_confirmation"
        done_bank_inv = sup.resume(
            thread_id=t_inv,
            client_id="client-1",
            approved=True,
            operation_id=p_bank_inv.confirmation["operation_id"],
        )
        assert done_bank_inv.status == "operation_completed"
        assert sup._graph.get_state({"configurable": {"thread_id": t_inv}}).values.get("active_operation_id") == (
            p_bank_inv.confirmation["operation_id"]
        )

        rec_inv = sup.reconcile_operation(operation_id=inv_op_id, client_id="client-1")
        assert rec_inv.status == "operation_completed"
        assert rec_inv.route == "invest"
        assert sup._graph.get_state({"configurable": {"thread_id": t_inv}}).values.get("active_operation_id") is None

        resumed_after_inv = sup.resume(thread_id=t_inv, client_id="client-1", approved=True)
        assert resumed_after_inv.route == "invest"
        assert resumed_after_inv.status == "operation_completed"
    finally:
        inv_store.close()
        dig_store.close()
        op_store.close()
        cp.close()
