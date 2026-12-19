"""Предоставляет контракты выдержек и клиент подписанной отчётности."""

from .excerpts import MAX_RAG_HITS, RagHit, RagSearchError, RagStatus
from .reporting import RagReportingClient

__all__ = ["MAX_RAG_HITS", "RagHit", "RagReportingClient", "RagSearchError", "RagStatus"]
