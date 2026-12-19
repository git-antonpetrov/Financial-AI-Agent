"""Предоставляет общие примитивы TLS/PKI, моделей, Vertex AI и PostgreSQL для подграфов рантайма."""

from __future__ import annotations

from importlib import import_module
from typing import Any

_EXPORTS: dict[str, tuple[str, str]] = {
    "LoadedMtlsMaterials": (".http_pki", "LoadedMtlsMaterials"),
    "ModelCallError": (".models", "ModelCallError"),
    "Route": (".models", "Route"),
    "PostgresCheckpointSaver": ("..storage.checkpointer", "PostgresCheckpointSaver"),
    "VertexModel": ("..llm.vertex", "VertexModel"),
    "VertexModelConfig": ("..llm.vertex", "VertexModelConfig"),
    "certificate_is_current": (".http_pki", "certificate_is_current"),
    "extract_media_type": (".http_pki", "extract_media_type"),
    "load_mtls_materials": (".http_pki", "load_mtls_materials"),
    "lock_postgres_thread": ("..storage.thread_lock", "lock_postgres_thread"),
    "mask_account_number": (".models", "mask_account_number"),
    "mask_card_number": (".models", "mask_card_number"),
    "mask_wallet_number": (".models", "mask_wallet_number"),
    "read_limited_identity_body": (".http_pki", "read_limited_identity_body"),
    "rsa_pss_padding": (".http_pki", "rsa_pss_padding"),
    "sanitize_card_text": (".models", "sanitize_card_text"),
    "sanitize_wallet_text": (".models", "sanitize_wallet_text"),
    "validate_https_origin": (".http_pki", "validate_https_origin"),
    "validate_identifier": (".models", "validate_identifier"),
    "validate_mtls_context": (".http_pki", "validate_mtls_context"),
    "validate_rsa_client_certificate": (".http_pki", "validate_rsa_client_certificate"),
    "verify_certificate_issued_by_ca": (".http_pki", "verify_certificate_issued_by_ca"),
}

__all__ = [
    "LoadedMtlsMaterials",
    "ModelCallError",
    "Route",
    "PostgresCheckpointSaver",
    "VertexModel",
    "VertexModelConfig",
    "certificate_is_current",
    "extract_media_type",
    "load_mtls_materials",
    "lock_postgres_thread",
    "mask_account_number",
    "mask_card_number",
    "mask_wallet_number",
    "read_limited_identity_body",
    "rsa_pss_padding",
    "sanitize_card_text",
    "sanitize_wallet_text",
    "validate_https_origin",
    "validate_identifier",
    "validate_mtls_context",
    "validate_rsa_client_certificate",
    "verify_certificate_issued_by_ca",
]


def __getattr__(name: str) -> Any:
    """Лениво импортирует экспортируемый символ при первом обращении."""
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(import_module(module_name, __name__), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    """Возвращает полный перечень доступных публичных имён пакета."""
    return sorted(set(globals()) | set(__all__))
