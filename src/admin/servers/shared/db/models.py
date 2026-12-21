"""
Модели SQLAlchemy для хранения документов, заявок RAG.
"""

from sqlalchemy import Column, DateTime, Integer, String, Text, UniqueConstraint
from sqlalchemy.sql import func

from src.admin.servers.shared.db.custom_types import EncryptedText
from src.admin.servers.shared.db.database import Base

MAX_RAG_EVENT_CHARS = 128 * 1024


class Document(Base):
    """Представляет документ в хранилище, отслеживает его статус обработки и метаданные."""

    __tablename__ = "documents"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String, nullable=False)
    file_hash = Column(String, index=True, nullable=False)
    system_name = Column(String, index=True, nullable=True)
    short_name = Column(String, index=True, nullable=True)
    agent_name = Column(String, index=True, nullable=False)
    status = Column(String, nullable=False)
    message = Column(Text, nullable=True)
    raw_content = Column(EncryptedText, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class AgentRequest(Base):
    """Хранит запрос ядра на добавление нормативного документа с обоснованием на двух языках."""

    __tablename__ = "agent_requests"

    id = Column(Integer, primary_key=True, index=True)
    agent_name = Column(String, index=True, nullable=False)
    document_name_ru = Column(String, nullable=False)
    document_name_en = Column(String, nullable=False)
    justification_ru = Column(Text, nullable=False)
    justification_en = Column(Text, nullable=False)
    status = Column(String, default="pending", nullable=False)
    version = Column(Integer, default=1, nullable=False)
    approved_by = Column(String, nullable=True)
    approved_at = Column(DateTime(timezone=True), nullable=True)
    rejected_by = Column(String, nullable=True)
    rejected_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class AuditLog(Base):
    """
    Неизменяемый криптографически связанный журнал аудита (Tamper-evident Hash-chained Audit Log).
    Каждая запись содержит SHA-256 хэш предыдущей записи (prev_hash), образуя целостную цепочку.
    """

    __tablename__ = "audit_logs"
    __table_args__ = (UniqueConstraint("prev_hash", name="uq_audit_logs_prev_hash"),)

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    actor = Column(String, nullable=False, index=True)
    actor_ip = Column(String, nullable=True)
    action = Column(String, nullable=False, index=True)
    resource = Column(String, nullable=True)
    status = Column(String, nullable=False, index=True)  # SUCCESS, FAILURE, WARNING
    details = Column(Text, nullable=True)
    prev_hash = Column(String, nullable=False)
    record_hash = Column(String, nullable=False, index=True)


class SystemSetting(Base):
    """
    Хранит системные настройки и секреты безопасности, прозрачно
    зашифрованные при хранении в базе данных с помощью AES-256-GCM.
    """

    __tablename__ = "system_settings"

    key = Column(String, primary_key=True, index=True)
    value = Column(EncryptedText, nullable=False)
    description = Column(String, nullable=True)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
