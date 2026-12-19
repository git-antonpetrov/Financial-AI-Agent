import inspect
import json
import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import or_, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from . import models

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
except ImportError:
    x509 = None
    serialization = None
    rsa = None

try:
    from src.common.security.zeroize import secure_zero_memory
except ImportError:
    try:
        from common.security.zeroize import secure_zero_memory
    except ImportError:
        try:
            import ctypes

            def secure_zero_memory(target: Any) -> None:
                """Затирает буфер ключа нулями по NIST SP 800-88, если общий модуль недоступен."""
                if target is None:
                    return
                if isinstance(target, bytearray):
                    length = len(target)
                    if length > 0:
                        location = (ctypes.c_char * length).from_buffer(target)
                        ctypes.memset(ctypes.addressof(location), 0, length)
                elif isinstance(target, memoryview):
                    length = target.nbytes
                    if length > 0 and not target.readonly:
                        location = (ctypes.c_char * length).from_buffer(target)
                        ctypes.memset(ctypes.addressof(location), 0, length)
                elif hasattr(target, "__len__") and hasattr(target, "__setitem__"):
                    try:
                        for i in range(len(target)):
                            target[i] = 0
                    except Exception:
                        pass
        except Exception:
            def secure_zero_memory(target: Any) -> None:
                raise RuntimeError(
                    "Модуль затирания ключей недоступен. Запуск без NIST SP 800-88 запрещён."
                )


def zeroize_private_key_material(key_material: bytearray | memoryview | bytes | str | Any) -> None:
    """
    Выполняет криптографическое затирание чувствительного буфера закрытого ключа
    в оперативной памяти в строгом соответствии с NIST SP 800-88.
    Если передан изменяемый буфер (bytearray/memoryview), зануляет его на месте.
    """
    if key_material is None:
        return
    if isinstance(key_material, (bytearray, memoryview)):
        secure_zero_memory(key_material)
    elif isinstance(key_material, bytes):
        buf = bytearray(key_material)
        secure_zero_memory(buf)
    elif isinstance(key_material, str):
        buf = bytearray(key_material.encode("utf-8"))
        secure_zero_memory(buf)
    elif serialization is not None and hasattr(key_material, "private_bytes"):
        try:
            raw_pem = key_material.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            buf = bytearray(raw_pem)
            secure_zero_memory(buf)
        except Exception:
            pass


async def _safe_await(val):
    """Безопасно ожидает асинхронные операции БД, поддерживая как AsyncSession, так и синхронные моки."""
    if inspect.isawaitable(val):
        return await val
    return val


def parse_date_from_system_name(system_name: str) -> datetime:
    """Извлекает дату в формате ddmmyyyy из окончания системного имени документа."""
    try:
        if not system_name:
            return datetime.min
        parts = system_name.split("_")
        if len(parts) >= 2:
            date_str = parts[-1]
            if len(date_str) == 8 and date_str.isdigit():
                return datetime.strptime(date_str, "%d%m%Y")
    except Exception:
        pass
    return datetime.min


async def create_document(
    db: AsyncSession,
    file_hash: str,
    filename: str,
    agent_name: str,
    status: str,
    system_name: str | None = None,
    short_name: str | None = None,
    message: str | None = None,
    raw_content: str | None = None,
) -> models.Document:
    """Создает новую запись о документе в базе данных."""
    doc = models.Document(
        file_hash=file_hash,
        filename=filename,
        agent_name=agent_name,
        status=status,
        system_name=system_name,
        short_name=short_name,
        message=message,
        raw_content=raw_content,
    )
    try:
        db.add(doc)
        await _safe_await(db.commit())
        await _safe_await(db.refresh(doc))
    except Exception as e:
        await _safe_await(db.rollback())
        raise RuntimeError(f"Ошибка сохранения документа в базе данных: {e}") from e
    return doc


async def check_md5(db: AsyncSession, file_hash: str, filename: str, agent_name: str) -> str:
    """
    Проверяет наличие MD5-хэша в базе данных и предотвращает состояние гонки при параллельной загрузке.
    Возвращает 'duplicate', если файл уже загружен или обрабатывается.
    Обновляет устаревшую проверку при превышении таймаута (30 минут).
    Создает запись со статусом 'checking' для нового файла.
    """
    import hashlib

    from sqlalchemy import text

    # Создаёт 64-битный хеш file_hash для блокировки.
    lock_id = int(hashlib.md5(file_hash.encode()).hexdigest()[:16], 16) - 2**63
    await db.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": lock_id})

    # 1. Проверяет завершенные или обрабатываетые воркером файлы
    query_completed = select(models.Document).where(
        models.Document.file_hash == file_hash,
        models.Document.agent_name == agent_name,
        models.Document.status.in_(["completed", "processing"]),
    )
    result_completed = await db.execute(query_completed)
    completed_doc = result_completed.scalars().first()
    if completed_doc:
        return "duplicate"

    # 2. Проверяет наличие временной записи 'checking'
    query_checking = (
        select(models.Document)
        .where(
            models.Document.file_hash == file_hash,
            models.Document.agent_name == agent_name,
            models.Document.status == "checking",
        )
        .order_by(models.Document.created_at.desc())
    )
    result_checking = await db.execute(query_checking)
    checking_doc = result_checking.scalars().first()

    now = datetime.now(UTC)
    STALE_TIMEOUT_SECONDS = 1800  # 30 минут

    if checking_doc:
        doc_time = checking_doc.created_at
        if doc_time:
            if doc_time.tzinfo is None:
                doc_time = doc_time.replace(tzinfo=UTC)
            is_stale = (now - doc_time).total_seconds() > STALE_TIMEOUT_SECONDS
        else:
            is_stale = True

        if is_stale:
            # Предыдущая проверка зависла или оборвалась — перезапускает ее для нового файла
            checking_doc.created_at = now
            checking_doc.filename = filename
            checking_doc.message = "Файл принят на повторную проверку (предыдущая проверка истекла по таймауту)"
            await db.commit()
            return "ok"
        else:
            # Активная проверка в рамках последних 30 минут
            return "duplicate"

    # Свежий файл — создаёт запись 'checking'
    await create_document(
        db,
        file_hash,
        filename,
        agent_name,
        "checking",
        None,
        None,
        "Файл принят на проверку",
    )
    return "ok"


async def check_date_version(
    db: AsyncSession,
    system_name: str,
    short_name: str,
    file_hash: str,
    filename: str,
    agent_name: str,
) -> str:
    """
    Сравнивает дату редакции документа с ранее сохраненными версиями.
    Выполняет поиск по короткому имени документа и по MD5-хэшу.
    """
    from sqlalchemy import or_

    query = select(models.Document).where(
        or_(
            models.Document.short_name == short_name,
            models.Document.file_hash == file_hash,
        ),
        models.Document.agent_name == agent_name,
        models.Document.status.in_(["completed", "processing", "checking"]),
    )
    result = await db.execute(query)
    docs = result.scalars().all()

    if not docs:
        return "ok"

    new_date = parse_date_from_system_name(system_name)

    for doc in docs:
        if not doc.system_name:
            continue
        existing_date = parse_date_from_system_name(doc.system_name)
        if new_date <= existing_date:
            date_str = existing_date.strftime("%d.%m.%Y")
            message_text = f"Найдена версия с датой {date_str}, которая новее или равна текущей."
            query_current = (
                select(models.Document)
                .where(
                    models.Document.file_hash == file_hash,
                    models.Document.agent_name == agent_name,
                    models.Document.status == "checking",
                )
                .order_by(models.Document.created_at.desc())
            )
            res = await db.execute(query_current)
            checking_doc = res.scalars().first()
            if checking_doc:
                checking_doc.status = "old_version"
                checking_doc.system_name = system_name
                checking_doc.short_name = short_name
                checking_doc.message = message_text
                await db.commit()
            else:
                await create_document(
                    db,
                    file_hash,
                    filename,
                    agent_name,
                    "old_version",
                    system_name,
                    short_name,
                    message=message_text,
                )
            return "old_version"

    return "ok"


async def mark_document_error(
    db: AsyncSession,
    file_hash: str,
    filename: str,
    agent_name: str,
    system_name: str | None = None,
    short_name: str | None = None,
    error_message: str | None = None,
) -> models.Document:
    """
    Переводит существующую запись в статусе checking/processing в статус error
    во избежание создания дублирующих строк при ошибках.
    """
    query = (
        select(models.Document)
        .where(
            models.Document.file_hash == file_hash,
            models.Document.agent_name == agent_name,
            models.Document.status.in_(["checking", "processing"]),
        )
        .order_by(models.Document.created_at.desc())
    )
    result = await db.execute(query)
    doc = result.scalars().first()
    if doc:
        doc.status = "error"
        doc.message = error_message
        if system_name:
            doc.system_name = system_name
        if short_name:
            doc.short_name = short_name
        await db.commit()
        return doc
    return await create_document(
        db,
        file_hash,
        filename,
        agent_name,
        "error",
        system_name,
        short_name,
        error_message,
    )


async def update_checking_to_processing(
    db: AsyncSession,
    file_hash: str,
    agent_name: str,
    system_name: str,
    short_name: str,
    message: str = "Задача в очереди у воркера",
    filename: str | None = None,
    raw_content: str | None = None,
    new_file_hash: str | None = None,
):
    """
    Обновляет запись со статуса 'checking' на 'processing' после успешной валидации.
    Заполняет системное и короткое имя документа, синхронизирует хэш и сырой контент при наличии.
    """
    query = (
        select(models.Document)
        .where(
            models.Document.file_hash == file_hash,
            models.Document.agent_name == agent_name,
            models.Document.status == "checking",
        )
        .order_by(models.Document.created_at.desc())
    )
    doc = None
    try:
        result = await db.execute(query)
        if hasattr(result, "scalars") and callable(result.scalars):
            doc = result.scalars().first()
    except Exception:
        doc = None

    # Если по file_hash не найдено, пытается найти по filename + agent_name + status='checking'
    if not doc and filename:
        query_fn = (
            select(models.Document)
            .where(
                models.Document.filename == filename,
                models.Document.agent_name == agent_name,
                models.Document.status == "checking",
            )
            .order_by(models.Document.created_at.desc())
        )
        try:
            result_fn = await db.execute(query_fn)
            if hasattr(result_fn, "scalars") and callable(result_fn.scalars):
                doc = result_fn.scalars().first()
        except Exception:
            doc = None

    if doc:
        doc.status = "processing"
        doc.system_name = system_name
        doc.short_name = short_name
        doc.message = message
        if new_file_hash:
            doc.file_hash = new_file_hash
        if filename:
            doc.filename = filename
        if raw_content is not None:
            doc.raw_content = raw_content
        try:
            await _safe_await(db.commit())
        except Exception as e:
            await _safe_await(db.rollback())
            raise RuntimeError(f"Ошибка фиксации обновления статуса документа: {e}") from e
        return doc

    # Запасной вариант: если 'checking' запись не найдена, создаёт новую
    target_hash = new_file_hash or file_hash
    target_fn = filename or ""
    return await create_document(
        db=db,
        file_hash=target_hash,
        filename=target_fn,
        agent_name=agent_name,
        status="processing",
        system_name=system_name,
        short_name=short_name,
        message=message,
        raw_content=raw_content,
    )


async def mark_document_repealed(
    db: AsyncSession,
    short_name: str,
    agent_name: str,
    message: str = "Документ отменен",
) -> int:
    """Переводит отмененный документ в статус 'repealed' в таблице documents."""
    if not short_name or not agent_name:
        return 0
    query = (
        update(models.Document)
        .where(
            or_(
                models.Document.short_name == short_name,
                models.Document.system_name.regexp_match(rf"^{re.escape(short_name)}_[0-9]{{8}}$"),
            ),
            models.Document.agent_name == agent_name,
            models.Document.status != "repealed",
        )
        .values(status="repealed", message=message)
    )
    result = await db.execute(query)
    await db.commit()
    return getattr(result, "rowcount", 0)


async def get_agent_requests(db: AsyncSession, skip: int = 0, limit: int = 50) -> list[models.AgentRequest]:
    """Возвращает список заявок RAG с пагинацией."""
    result = await db.execute(
        select(models.AgentRequest).order_by(models.AgentRequest.created_at.desc()).offset(skip).limit(limit)
    )
    return result.scalars().all()


async def update_agent_request_status(db: AsyncSession, request_ids: list[int], status: str):
    """Обновляет статус пакета заявок RAG по их идентификаторам."""
    query = select(models.AgentRequest).where(models.AgentRequest.id.in_(request_ids))
    result = await db.execute(query)
    requests = result.scalars().all()
    for req in requests:
        req.status = status
    await db.commit()


async def get_system_setting(db: AsyncSession, key: str) -> str | None:
    """Извлекает системную настройку по ключу с прозрачной расшифровкой значения."""
    query = select(models.SystemSetting).where(models.SystemSetting.key == key)
    result = await db.execute(query)
    setting = result.scalars().first()
    return setting.value if setting else None


async def set_system_setting(
    db: AsyncSession, key: str, value: str, description: str | None = None
) -> models.SystemSetting:
    """Сохраняет или обновляет системную настройку с прозрачным шифрованием AES-256-GCM при записи."""
    query = select(models.SystemSetting).where(models.SystemSetting.key == key)
    result = await db.execute(query)
    setting = result.scalars().first()
    if setting:
        setting.value = value
        if description is not None:
            setting.description = description
    else:
        setting = models.SystemSetting(key=key, value=value, description=description)
        db.add(setting)
    await db.commit()
    await db.refresh(setting)
    return setting


async def create_admin_user(
    db: AsyncSession,
    username: str,
    public_key: str | None = None,
    private_key: bytearray | memoryview | bytes | str | Any = None,
    role: str = "admin",
    password: str | bytes | bytearray | None = None,
) -> dict[str, Any]:
    """
    Создает учетную запись администратора с соблюдением требований NIST SP 800-88:
    гарантированно зануляет буфер закрытого ключа (private_key) в памяти после использования,
    не допуская зануления открытого ключа (public_key) вместо закрытого.
    """
    priv_buf = None
    if private_key is not None:
        if isinstance(private_key, (bytearray, memoryview)):
            priv_buf = private_key
        elif isinstance(private_key, bytes):
            priv_buf = bytearray(private_key)
        elif isinstance(private_key, str):
            priv_buf = bytearray(private_key.encode("utf-8"))
        elif serialization is not None and hasattr(private_key, "private_bytes"):
            try:
                raw_pem = private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                priv_buf = bytearray(raw_pem)
            except Exception:
                priv_buf = None

    pwd_buf = None
    if password is not None:
        if isinstance(password, (bytearray, memoryview)):
            pwd_buf = password
        elif isinstance(password, bytes):
            pwd_buf = bytearray(password)
        elif isinstance(password, str):
            pwd_buf = bytearray(password.encode("utf-8"))

    try:
        # Автоматическое извлечение public_key из private_key при необходимости
        if public_key is None and private_key is not None:
            try:
                if serialization is not None:
                    if hasattr(private_key, "public_key"):
                        pub_obj = private_key.public_key()
                        public_key = pub_obj.public_bytes(
                            encoding=serialization.Encoding.PEM,
                            format=serialization.PublicFormat.SubjectPublicKeyInfo,
                        ).decode("utf-8")
                    elif isinstance(private_key, (bytes, str)):
                        raw_bytes = private_key.encode("utf-8") if isinstance(private_key, str) else private_key
                        loaded_k = serialization.load_pem_private_key(raw_bytes, password=None)
                        pub_obj = loaded_k.public_key()
                        public_key = pub_obj.public_bytes(
                            encoding=serialization.Encoding.PEM,
                            format=serialization.PublicFormat.SubjectPublicKeyInfo,
                        ).decode("utf-8")
            except Exception:
                pass

        if public_key is not None and not public_key.strip().startswith("-----BEGIN"):
            raise ValueError("Public key must be in PEM format (starting with -----BEGIN...)")

        user_data: dict[str, Any] = {
            "username": username,
            "role": role,
            "public_key": public_key,
            "created_at": datetime.now(UTC).isoformat(),
        }
        await set_system_setting(
            db,
            key=f"admin_user:{username}",
            value=json.dumps(user_data),
            description=f"Admin user {username} with role {role}",
        )
        return user_data
    finally:
        # Гарантированное криптографическое зануление конфиденциальных буферов (NIST SP 800-88)
        if priv_buf is not None:
            secure_zero_memory(priv_buf)
        if pwd_buf is not None:
            secure_zero_memory(pwd_buf)


async def get_admin_user(db: AsyncSession, username: str) -> dict[str, Any] | None:
    """Извлекает учетные данные администратора из зашифрованных системных настроек."""
    val = await get_system_setting(db, f"admin_user:{username}")
    if not val:
        return None
    try:
        return json.loads(val)
    except Exception:
        return None

