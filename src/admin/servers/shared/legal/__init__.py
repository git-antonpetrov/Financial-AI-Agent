"""Реэкспортирует чистые SQL-предикаты применимости правовых редакций."""

from src.admin.servers.shared.legal.predicates import APPLICABLE_SQL, PUBLISHED_SQL

__all__ = ["APPLICABLE_SQL", "PUBLISHED_SQL"]
