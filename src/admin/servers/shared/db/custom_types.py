"""
Пользовательские типы данных SQLAlchemy для шифрования данных при хранении (Data at Rest).
Обеспечивают прозрачное шифрование конфиденциальных полей базы данных с помощью AES-256-GCM.
"""

from typing import Any

from sqlalchemy.types import Text, TypeDecorator


class EncryptedText(TypeDecorator):
    """
    SQLAlchemy тип для прозрачного шифрования текстовых данных при записи в БД (Data at Rest)
    и расшифровки при чтении с использованием алгоритма AES-256-GCM.

    Принимает только корректные зашифрованные пакеты ENC1 или ENC2.
    """

    impl = Text
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Any) -> str | None:
        if value is None:
            return None
        from src.admin.servers.shared.security.encryption import encrypt_text_at_rest
        return encrypt_text_at_rest(str(value))

    def process_result_value(self, value: Any, dialect: Any) -> str | None:
        """Отклоняет открытый текст и повреждённые шифротексты во всех режимах."""
        if value is None:
            return None
        from src.admin.servers.shared.security.encryption import decrypt_text_at_rest
        return decrypt_text_at_rest(str(value))
