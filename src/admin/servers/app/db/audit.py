"""Реэкспортирует функции журнала аудита из общего слоя БД для обратной совместимости."""

from src.admin.servers.shared.db.audit import (
    GENESIS_HASH,
    compute_audit_hash,
    format_audit_timestamp,
    get_audit_logs,
    get_audit_summary,
    log_audit_event,
    verify_audit_chain,
)

__all__ = [
    "GENESIS_HASH",
    "compute_audit_hash",
    "format_audit_timestamp",
    "get_audit_logs",
    "get_audit_summary",
    "log_audit_event",
    "verify_audit_chain",
]
