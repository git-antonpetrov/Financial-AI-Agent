"""
Pydantic-схемы валидации запросов и ответов API администратора и ядра.
"""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class TokenResponse(BaseModel):
    """Схема ответа успешной аутентификации с токеном доступа и токеном обновления."""

    access_token: str = Field(..., description="JWT-токен доступа (короткоживущий)")
    token_type: str = Field(default="bearer", description="Тип токена")
    refresh_token: str | None = Field(default=None, description="JWT-токен обновления для ротации (RTR)")
    expires_in: int | None = Field(default=None, description="Срок действия токена доступа в секундах")
    role: str | None = Field(default=None, description="Каноническая роль пользователя RBAC")


class RefreshTokenRequest(BaseModel):
    """Схема запроса обновления пары токенов по схеме RTR."""

    refresh_token: str = Field(..., min_length=10, description="JWT refresh-токен")


class LogoutRequest(BaseModel):
    """Схема запроса выхода с опциональным отзывом refresh-токена."""

    refresh_token: str | None = Field(default=None, description="Опциональный refresh-токен для отзыва")


class UploadResponse(BaseModel):
    """Схема ответа при загрузке документа в очередь обработки."""

    status: str = Field(..., description="Статус постановки задачи в очередь")
    message: str = Field(..., description="Поясняющее сообщение")
    agent: str | None = Field(default=None, description="Имя агента")
    action: str | None = Field(default=None, description="Действие над документом")


class LinkedRevisionResponse(BaseModel):
    """Описывает привязку заявки агента к загруженной редакции документа."""

    document_id: str
    origin_id: str
    revision_id: str
    upload_id: str
    uploaded_by: str
    uploaded_at: datetime


class AgentRequestActionResult(BaseModel):
    """Содержит итог обработки одной заявки в пакетной операции."""

    request_id: int
    status: str
    changed: bool
    version: int | None = None
    error: str | None = None
    error_code: str | None = None


class BatchActionResponse(BaseModel):
    """Схема ответа при пакетном изменении статуса заявок RAG."""

    status: str = Field(default="ok", description="Статус выполнения операции: ok, partial или error")
    results: list[AgentRequestActionResult] = Field(
        default_factory=list, description="Детальный результат по каждой переданной заявке"
    )


class AgentRequestResponse(BaseModel):
    """Схема представления заявки ядра на добавление документа."""

    id: int
    agent_name: str
    document_name_ru: str
    document_name_en: str
    justification_ru: str
    justification_en: str
    status: str
    created_at: datetime
    version: int = 1
    approved_by: str | None = None
    approved_at: datetime | None = None
    rejected_by: str | None = None
    rejected_at: datetime | None = None
    linked_revisions: list[LinkedRevisionResponse] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)


class AgentRequestBatchAction(BaseModel):
    """Схема пакетного действия над заявками RAG."""

    request_ids: list[int] = Field(..., min_length=1, max_length=100, description="Список идентификаторов заявок")


class CertificateRevokeRequest(BaseModel):
    """Запрос мгновенного отзыва сертификата по серийному номеру."""

    serial: str = Field(
        ...,
        min_length=1,
        max_length=128,
        pattern=r"^(0x)?[0-9a-fA-F]+$",
        description="Серийный номер сертификата в десятичной или шестнадцатеричной записи",
    )
    fingerprint: str | None = Field(
        default=None,
        max_length=128,
        description="Отпечаток сертификата, если он известен",
    )
    reason: str = Field(
        default="Compromised",
        min_length=1,
        max_length=255,
        description="Причина отзыва",
    )


# --- СХЕМЫ ДЛЯ ЖУРНАЛА АУДИТА (AUDIT TRAIL / HASH-CHAINING) ---


class AuditLogEntryResponse(BaseModel):
    """Схема отдельной записи в криптографически связанном журнале аудита."""

    id: int = Field(..., description="Уникальный идентификатор записи")
    timestamp: datetime = Field(..., description="Метка времени фиксации события (UTC)")
    actor: str = Field(..., description="Инициатор события (admin, agent, system)")
    actor_ip: str | None = Field(default=None, description="IP-адрес инициатора")
    action: str = Field(..., description="Тип действия (например, AUTH_LOGIN_SUCCESS, KEY_ROTATED)")
    resource: str | None = Field(default=None, description="Целевой ресурс")
    status: str = Field(..., description="Результат операции (SUCCESS, FAILURE, WARNING)")
    details: str | None = Field(default=None, description="Дополнительный контекст/метаданные")
    prev_hash: str = Field(..., description="SHA-256 хэш предыдущей записи аудита")
    record_hash: str = Field(..., description="SHA-256 хэш текущей записи (контроль целостности)")

    model_config = ConfigDict(from_attributes=True)


class AuditLogListResponse(BaseModel):
    """Схема ответа со списком записей журнала аудита и пагинацией."""

    total: int = Field(..., description="Всего записей, удовлетворяющих фильтру")
    items: list[AuditLogEntryResponse] = Field(..., description="Список записей журнала аудита")
    limit: int = Field(..., description="Лимит выборки на страницу")
    offset: int = Field(..., description="Смещение выборки")


class AuditVerifyResponse(BaseModel):
    """Схема ответа криптографической проверки целостности журнала аудита."""

    is_valid: bool = Field(..., description="Флаг целостности цепочки хэшей (True - подделок нет)")
    total_records: int = Field(..., description="Количество проверенных записей")
    broken_record_id: int | None = Field(
        default=None,
        description="ID скомпрометированной записи при обнаружении подделки",
    )
    broken_record_index: int | None = Field(default=None, description="Индекс скомпрометированной записи в цепочке")
    details: str | None = Field(default=None, description="Подробный отчет проверки целостности")


class AuditSummaryResponse(BaseModel):
    """Схема сводной статистики по журналу аудита и состоянию цепочки."""

    total_records: int = Field(..., description="Всего зафиксировано событий")
    success_count: int = Field(..., description="Количество успешных операций")
    failure_count: int = Field(..., description="Количество неудачных операций/ошибок")
    warning_count: int = Field(..., description="Количество предупреждений")
    last_event: AuditLogEntryResponse | None = Field(default=None, description="Последнее зафиксированное событие")
    is_chain_intact: bool = Field(..., description="Статус криптографической целостности цепочки")
    verification_details: str | None = Field(default=None, description="Детализация состояния цепочки")


# --- СХЕМЫ ДЛЯ РОЛЕВОЙ МОДЕЛИ ДОСТУПА (RBAC) ---


class CurrentUserResponse(BaseModel):
    """Схема профиля текущего авторизованного пользователя с ролью и списком прав."""

    username: str = Field(..., description="Имя пользователя / субъекта")
    role: str = Field(..., description="Назначенная роль (superadmin, operator, auditor)")
    permissions: list[str] = Field(..., description="Список активных гранулярных разрешений пользователя")


class RoleInfoResponse(BaseModel):
    """Информация о роли в системе и её полномочиях."""

    role: str = Field(..., description="Название роли")
    description: str = Field(..., description="Описание назначения роли")
    permissions: list[str] = Field(..., description="Список разрешений данной роли")


class RoleMatrixResponse(BaseModel):
    """Матрица ролей и разрешений системы RBAC."""

    roles: list[RoleInfoResponse] = Field(..., description="Доступные роли и их полномочия")
    all_permissions: list[str] = Field(..., description="Полный перечень гранулярных разрешений в системе")


class TwoFactorPairRequest(BaseModel):
    """Схема запроса первоначальной привязки 2FA аутентификатора из клиента."""

    username: str = Field(default="admin", description="Имя пользователя администратора")
    password: str = Field(..., min_length=1, description="Мастер-пароль администратора")
    setup_token: str | None = Field(default=None, description="Опциональный bootstrap/recovery токен")


class TwoFactorPairResponse(BaseModel):
    """Схема ответа с данными привязки 2FA (SVG QR-код, текстовый ключ и URI)."""

    status: str = Field(default="ok", description="Статус операции")
    secret: str = Field(..., description="Секретный ключ Base32 TOTP")
    provisioning_uri: str = Field(..., description="URI формата otpauth://totp/...")
    qr_svg: str = Field(..., description="Векторный SVG код для встраивания без CDN")
    issuer: str = Field(default="Financial-AI-Agent", description="Эмитент токена")
    is_enrolled: bool = Field(default=False, description="Признак завершенности первичной настройки")
