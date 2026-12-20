"""Реэкспортирует EncryptedText из общего слоя БД для обратной совместимости."""

from src.admin.servers.shared.db.custom_types import EncryptedText

__all__ = ["EncryptedText"]
