"""Хранит обезличенные аналитические снимки и состояние уточнения диалога в SQLite."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
import sqlite3
import threading
from typing import TYPE_CHECKING, Any

from ..digital.models import mask_wallet_number
from ..shared import sqlite_utils
from ..shared.models import mask_account_number, validate_identifier
from .models import ALL_ANALYTICS_DOMAINS, AnalyticsDomain, canonical_json, sanitize_analytics_text

if TYPE_CHECKING:
    from ..privacy.store import StateCipher

_FORBIDDEN_SNAPSHOT_KEYS = frozenset(
    {
        "description",
        "signed_receipt",
        "signature",
        "contract_code",
        "error_message",
        "reason",
        "card_number",
    }
)
_PRESERVED_ID_KEYS = frozenset(
    {
        "id",
        "client_id",
        "account_id",
        "wallet_id",
        "sender_wallet_id",
        "receiver_wallet_id",
        "creator_wallet_id",
        "smart_contract_id",
        "idempotency_key",
        "close_idempotency_key",
        "payout_key",
        "counterparty_account_id",
        "bank_account_id",
        "source_bank_account_id",
        "payout_account_id",
        "strategy_id",
        "order_id",
        "tariff_id",
        "contract_hash",
        "settlement_receipt_id",
        "connection_id",
    }
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS analytics_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id TEXT NOT NULL,
    source TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    history_from TEXT,
    history_to TEXT,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS analytics_snapshots_lookup
ON analytics_snapshots(client_id, source, connection_id, captured_at, id);

CREATE TABLE IF NOT EXISTS analytics_dialog_state (
    thread_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS analytics_dialog_owner
ON analytics_dialog_state(thread_id, client_id);
"""


def _validate_source(source: str) -> AnalyticsDomain:
    """Проверяет допустимое имя доменного источника аналитики."""
    if source not in ALL_ANALYTICS_DOMAINS:
        raise ValueError(f"Неизвестный источник аналитики: {source}")
    return source  # type: ignore[return-value]


def _normalize_utc_iso(value: str | datetime) -> str:
    """Преобразует дату-время в канонический формат ISO-8601 UTC."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        parsed = datetime.fromisoformat(text)
    else:
        raise ValueError("Отметка времени снимка должна быть непустой строкой ISO-8601 или datetime.")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    else:
        parsed = parsed.astimezone(UTC)
    return parsed.isoformat()


def _normalize_optional_utc_iso(value: str | datetime | None) -> str | None:
    """Преобразует необязательную отметку времени в ISO-8601 UTC или возвращает ``None``."""
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    return _normalize_utc_iso(value)


def _sanitize_snapshot_value(value: Any, *, field_key: str | None = None) -> Any:
    """Удаляет запрещённые поля, секреты и полные номера перед сохранением снимка."""
    if field_key == "account_number":
        return mask_account_number(value)
    if field_key == "wallet_number":
        return mask_wallet_number(value)
    if field_key in _PRESERVED_ID_KEYS:
        return value
    if isinstance(value, str):
        return sanitize_analytics_text(value)
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if key_str in _FORBIDDEN_SNAPSHOT_KEYS:
                continue
            sanitized[key_str] = _sanitize_snapshot_value(item, field_key=key_str)
        return sanitized
    if isinstance(value, list):
        return [_sanitize_snapshot_value(item) for item in value]
    return value


def _decode_snapshot_row(row: sqlite3.Row, *, state_cipher: StateCipher) -> dict[str, Any]:
    """Расшифровывает и преобразует строку таблицы ``analytics_snapshots`` в словарь снимка."""
    row_id = int(row["id"])
    client_id = str(row["client_id"])
    payload = state_cipher.decrypt_json(
        row["payload"],
        table="analytics_snapshots",
        row_key=str(row_id),
        client_id=client_id,
    )
    if not isinstance(payload, dict):
        raise ValueError("Повреждённый JSON снимка аналитики.")
    return {
        "id": row_id,
        "client_id": client_id,
        "source": row["source"],
        "connection_id": row["connection_id"],
        "captured_at": row["captured_at"],
        "history_from": row["history_from"],
        "history_to": row["history_to"],
        "payload": payload,
    }


def _snapshot_sort_key(item: dict[str, Any]) -> tuple[datetime, int]:
    """Возвращает ключ хронологической сортировки снимков в UTC."""
    parsed = sqlite_utils._parse_iso_utc(item.get("captured_at"))
    return (parsed or datetime.min.replace(tzinfo=UTC), int(item.get("id") or 0))


class AnalyticsStore:
    """Управляет таблицами снимков и диалогового контекста аналитики в SQLite."""

    def __init__(self, path: str | Path, *, state_cipher: StateCipher | None = None) -> None:
        """Открывает локальный SQLite-файл или базу в памяти, настраивает шифрование и таблицы.

        Аргументы:
            path: Путь к файлу SQLite или ``:memory:``.
            state_cipher: Необязательный шифратор ``StateCipher`` для защиты колонок ``payload``.
        """
        self._lock = threading.RLock()
        self._db_path = sqlite_utils._resolve_file_db_path(path)
        self._state_cipher = (
            state_cipher if state_cipher is not None else sqlite_utils.resolve_state_cipher(path)
        )
        self._db = sqlite_utils._open_sqlite(path)
        self._closed = False
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA synchronous=FULL")
        try:
            self._db.executescript(_SCHEMA)
            sqlite_utils._restrict_sqlite_files(self._db_path)
        except BaseException:
            self._db.close()
            self._closed = True
            raise

    @property
    def db_path(self) -> Path | None:
        """Возвращает канонический путь к файлу SQLite либо ``None`` для БД в памяти."""
        return self._db_path

    def close(self) -> None:
        """Закрывает соединение с SQLite."""
        with self._lock:
            if not self._closed:
                try:
                    sqlite_utils._restrict_sqlite_files(self._db_path)
                finally:
                    self._db.close()
                    self._closed = True

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Обеспечивает исключительную транзакцию ``BEGIN IMMEDIATE`` в SQLite."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._db.execute("COMMIT")
                sqlite_utils._restrict_sqlite_files(self._db_path)
            except BaseException:
                sqlite_utils._rollback_if_active(self._db)
                raise

    def save_snapshot(
        self,
        *,
        client_id: str,
        source: AnalyticsDomain,
        connection_id: str,
        captured_at: str | datetime,
        history_from: str | datetime | None,
        history_to: str | datetime | None,
        payload: dict[str, Any],
    ) -> None:
        """Сохраняет новый обезличенный снимок источника, не удаляя прежние успешные снимки."""
        clean_client = validate_identifier(client_id, field_name="client_id")
        clean_source = _validate_source(source)
        clean_conn = validate_identifier(connection_id, field_name="connection_id")
        norm_captured = _normalize_utc_iso(captured_at)
        norm_from = _normalize_optional_utc_iso(history_from)
        norm_to = _normalize_optional_utc_iso(history_to)
        if not isinstance(payload, dict):
            raise ValueError("Полезная нагрузка снимка должна быть словарём.")
        safe_payload = _sanitize_snapshot_value(payload)
        encoded = canonical_json(safe_payload)

        with self.transaction() as db:
            cursor = db.execute(
                """
                INSERT INTO analytics_snapshots (
                    client_id, source, connection_id, captured_at, history_from, history_to, payload
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (clean_client, clean_source, clean_conn, norm_captured, norm_from, norm_to, ""),
            )
            snapshot_id = str(int(cursor.lastrowid))
            encrypted_payload = self._state_cipher.encrypt_text(
                encoded,
                table="analytics_snapshots",
                row_key=snapshot_id,
                client_id=clean_client,
            )
            db.execute(
                "UPDATE analytics_snapshots SET payload = ? WHERE id = ?",
                (encrypted_payload, int(snapshot_id)),
            )

    def get_latest_snapshot(
        self,
        *,
        client_id: str,
        source: AnalyticsDomain,
        connection_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Возвращает самый свежий снимок строго указанного клиента и источника."""
        snapshots = self.list_snapshots(client_id=client_id, source=source, connection_id=connection_id)
        return snapshots[-1] if snapshots else None

    def list_snapshots(
        self,
        *,
        client_id: str,
        source: AnalyticsDomain,
        connection_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Возвращает хронологический список снимков строго указанного клиента и источника."""
        clean_client = validate_identifier(client_id, field_name="client_id")
        clean_source = _validate_source(source)
        with self._lock:
            if connection_id is not None:
                clean_conn = validate_identifier(connection_id, field_name="connection_id")
                rows = self._db.execute(
                    """
                    SELECT id, client_id, source, connection_id, captured_at, history_from, history_to, payload
                    FROM analytics_snapshots
                    WHERE client_id = ? AND source = ? AND connection_id = ?
                    ORDER BY captured_at ASC, id ASC
                    """,
                    (clean_client, clean_source, clean_conn),
                ).fetchall()
            else:
                rows = self._db.execute(
                    """
                    SELECT id, client_id, source, connection_id, captured_at, history_from, history_to, payload
                    FROM analytics_snapshots
                    WHERE client_id = ? AND source = ?
                    ORDER BY captured_at ASC, id ASC
                    """,
                    (clean_client, clean_source),
                ).fetchall()
        decoded = [_decode_snapshot_row(row, state_cipher=self._state_cipher) for row in rows]
        decoded.sort(key=_snapshot_sort_key)
        return decoded

    def has_any_snapshot(self) -> bool:
        """Сообщает о наличии хотя бы одного сохранённого снимка без раскрытия владельцев."""
        with self._lock:
            row = self._db.execute("SELECT 1 FROM analytics_snapshots LIMIT 1").fetchone()
        return row is not None

    def get_dialog_state(self, *, thread_id: str, client_id: str) -> dict[str, Any] | None:
        """Возвращает обезличенный контекст уточнения и отклоняет доступ другого клиента."""
        clean_thread = validate_identifier(thread_id, field_name="thread_id")
        clean_client = validate_identifier(client_id, field_name="client_id")
        with self._lock:
            row = self._db.execute(
                "SELECT client_id, payload, updated_at FROM analytics_dialog_state WHERE thread_id = ?",
                (clean_thread,),
            ).fetchone()
        if row is None:
            return None
        if row["client_id"] != clean_client:
            raise PermissionError("Доступ к состоянию аналитического диалога другого клиента запрещён.")
        parsed = self._state_cipher.decrypt_json(
            row["payload"],
            table="analytics_dialog_state",
            row_key=clean_thread,
            client_id=clean_client,
        )
        if not isinstance(parsed, dict):
            return None
        parsed["updated_at"] = row["updated_at"]
        return parsed

    def save_dialog_state(
        self,
        *,
        thread_id: str,
        client_id: str,
        pending_scenario: str,
        data_mode: str,
        timezone: str | None,
        domains: list[str] | None,
        clarification_question: str,
        updated_at: str | datetime | None = None,
    ) -> None:
        """Сохраняет обезличенный контекст уточнения периода с привязкой к владельцу потока."""
        clean_thread = validate_identifier(thread_id, field_name="thread_id")
        clean_client = validate_identifier(client_id, field_name="client_id")
        safe_question = sanitize_analytics_text(clarification_question) or ""
        ts = _normalize_utc_iso(updated_at) if updated_at is not None else sqlite_utils._now_iso()
        context_payload = {
            "pending_scenario": str(pending_scenario),
            "data_mode": str(data_mode),
            "timezone": timezone,
            "domains": list(domains) if domains else None,
            "clarification_question": safe_question,
            "updated_at": ts,
        }
        encoded = self._state_cipher.encrypt_text(
            canonical_json(context_payload),
            table="analytics_dialog_state",
            row_key=clean_thread,
            client_id=clean_client,
        )

        with self.transaction() as db:
            existing = db.execute(
                "SELECT client_id FROM analytics_dialog_state WHERE thread_id = ?",
                (clean_thread,),
            ).fetchone()
            if existing is not None and existing["client_id"] != clean_client:
                raise PermissionError("Доступ к состоянию аналитического диалога другого клиента запрещён.")
            db.execute(
                """
                INSERT INTO analytics_dialog_state (thread_id, client_id, payload, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(thread_id) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (clean_thread, clean_client, encoded, ts),
            )

    def clear_dialog_state(self, *, thread_id: str, client_id: str) -> None:
        """Удаляет завершённый контекст уточнения после проверки владельца потока."""
        clean_thread = validate_identifier(thread_id, field_name="thread_id")
        clean_client = validate_identifier(client_id, field_name="client_id")
        with self.transaction() as db:
            existing = db.execute(
                "SELECT client_id FROM analytics_dialog_state WHERE thread_id = ?",
                (clean_thread,),
            ).fetchone()
            if existing is None:
                return
            if existing["client_id"] != clean_client:
                raise PermissionError("Доступ к состоянию аналитического диалога другого клиента запрещён.")
            db.execute(
                "DELETE FROM analytics_dialog_state WHERE thread_id = ? AND client_id = ?",
                (clean_thread, clean_client),
            )
