"""Проверяет сохранение неопределённости при потере привязки после первого POST."""

from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest

from src.agent_runtime import BankServiceAmbiguousError, InMemoryBankOperationStore, Supervisor
from src.agent_runtime.privacy import PrivacyEngine
from tests.helpers import pg_support
from tests.agent_runtime.test_agent_runtime_bank import FakeBankService, StubBankModel


@pytest.mark.parametrize("intent", [
    '{"action":"transfer","account_id":"acc-1","transfer_type":"phone","destination":"c2","amount":"10.00"}',
    '{"action":"create_autopayment","account_id":"acc-1","amount":"25.00",'
    '"recipient":"ЖКУ","schedule":"monthly","next_payment_date":"2026-12-01"}',
])
@pytest.mark.parametrize("change", [
    "UPDATE privacy_draft_bindings SET expires_at='2000-01-01T00:00:00+00:00'",
    "DELETE FROM privacy_draft_bindings",
])
def test_missing_binding_blocks_retry_before_post(tmp_path: Path, intent: str, change: str) -> None:
    """При сверке перевода и автоплатежа повтор возможен только с действительным согласием."""
    path = tmp_path / "state"
    bank = FakeBankService()
    store = InMemoryBankOperationStore()
    with closing(PrivacyEngine.from_db_path(path)) as privacy:
        sup = Supervisor(StubBankModel(intent), bank_service=bank, operation_store=store, privacy_engine=privacy)
        draft = sup.run("Платёж", client_id="client-1", thread_id="dialog")
        assert draft.status == "awaiting_confirmation"
        operation_id = draft.confirmation["operation_id"]
        bank.mutation_error = BankServiceAmbiguousError("таймаут")
        result = sup.resume(thread_id="dialog", client_id="client-1", approved=True, operation_id=operation_id)
        assert result.status == "operation_uncertain"
        bank.mutation_error = None
        with closing(pg_support.connect(path)) as db:
            assert db.execute(change).rowcount == 1
            db.commit()
        with patch.object(store, "try_record_post", wraps=store.try_record_post) as post:
            checked = sup.reconcile_operation(operation_id=operation_id, client_id="client-1")
            assert checked.status == "operation_uncertain"
            assert store.get(operation_id).status == "uncertain"
            post.assert_not_called()
        assert sum(name in ("transfer", "create_autopayment") for name, _ in bank.calls) == 1
