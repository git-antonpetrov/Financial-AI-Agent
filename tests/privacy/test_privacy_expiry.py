"""Проверяет срок соответствий, изоляцию очистки и удержание реквизитов для сверки."""

from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tests.helpers import pg_support

import pytest

from src.agent_runtime.privacy.errors import PrivacyStorageError
from src.agent_runtime.privacy.models import EntityCategory, PrivacyPrincipal, PrivacyScope, TokenRecord
from src.agent_runtime.privacy.store import PrivacyStore

_OWNER = PrivacyPrincipal("клиент", PrivacyScope.DIALOG, "диалог")


def _issue(store: PrivacyStore, principal: PrivacyPrincipal = _OWNER, expiry: str | None = None) -> TokenRecord:
    """Выпускает один и тот же тестовый адрес в указанной области."""
    return store.get_or_create_token(
        principal=principal, category=EntityCategory.EMAIL, original_value="demo@example.org",
        canonical_key="demo@example.org", expires_at=expiry,
    )


def test_expiry_and_reissue_after_reopen(tmp_path: Path) -> None:
    """После очистки и повторного открытия прежний идентификатор не оживает."""
    path = tmp_path / "runtime.db"
    with PrivacyStore(path) as store:
        stale = _issue(store, expiry=(datetime.now(UTC) - timedelta(hours=1)).isoformat())
        assert store.verify_token(stale.token, principal=_OWNER) is None
    with PrivacyStore(path) as store, closing(pg_support.connect(path)) as db:
        assert db.execute("SELECT count(*) FROM privacy_mappings").fetchone()[0] == 0
        issued = _issue(store)
        assert issued.token != stale.token
        assert timedelta(hours=23) < datetime.fromisoformat(issued.expires_at) - datetime.now(UTC) <= timedelta(days=1)
        assert _issue(store).token == issued.token
        other = PrivacyPrincipal("другой", PrivacyScope.DIALOG, "диалог")
        foreign = _issue(store, other)
        assert store.delete_scope(_OWNER) == 1
        assert store.verify_token(foreign.token, principal=other) == foreign
        assert _issue(store).token != issued.token
        assert store.verify_token(issued.token, principal=_OWNER) is None


def test_expiry_cannot_be_extended_by_sql(tmp_path: Path) -> None:
    """Подмена срока действия нарушает привязку шифротекста."""
    path = tmp_path / "runtime.db"
    with PrivacyStore(path) as store, closing(pg_support.connect(path)) as db:
        token = _issue(store).token
        db.execute("UPDATE privacy_mappings SET expires_at='2099-01-01T00:00:00+00:00'")
        db.commit()
        with pytest.raises(PrivacyStorageError):
            store.verify_token(token, principal=_OWNER)


def test_pending_binding_retains_only_its_token(tmp_path: Path) -> None:
    """Привязка с кириллическими идентификаторами удерживает запись до сверки."""
    path = tmp_path / "runtime.db"
    with PrivacyStore(path) as store, closing(pg_support.connect(path)) as db:
        token = _issue(store).token
        details = dict(
            operation_id="operation", client_id="клиент", thread_id="диалог",
            domain="bank", draft_hash="a" * 64, resolved_details={"amount": "1.00"},
        )
        store.create_draft_binding(**details, tokens=[token])
        assert store.delete_scope(_OWNER) == 0
        assert store.consume_draft_binding(**details).consumed
        db.execute("""
            INSERT INTO bank_operations (
                operation_id,thread_id,client_id,action,connection_id,environment,idempotency_key,
                draft_hash,execution_params_json,display_json,confirmation_json,supports_idempotency,
                supports_reconcile,status,attempt_count,created_at,expires_at,updated_at
            ) VALUES ('operation','thread','alice','transfer','bank','test','key','hash','{}','{}','{}',
                      1,1,'uncertain',1,'now','later','now')
        """)
        db.execute("UPDATE privacy_draft_bindings SET expires_at='2000-01-01T00:00:00+00:00'")
        db.commit()
        assert store.delete_scope(_OWNER) == 0
        db.execute("UPDATE bank_operations SET status='completed'")
        db.commit()
        assert store.delete_scope(_OWNER) == 1
