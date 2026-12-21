"""Валидирует и нормализует основания загрузки документов на рабочей станции."""

import hashlib
import json

from pydantic import ValidationError

from src.admin.document_processing.contracts.upload import (
    MAX_MANUAL_REASON_LENGTH,
    UploadOrigin,
)


def parse_request_ids(raw: object) -> tuple[int, ...]:
    """Разбирает идентификаторы заявок из JSON-списка, CSV или последовательности."""
    if raw is None:
        return ()
    items: list[object]
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            return ()
        if cleaned.startswith("["):
            try:
                parsed = json.loads(cleaned)
            except json.JSONDecodeError as exc:
                raise ValueError("Некорректный JSON в списке идентификаторов заявок.") from exc
            if not isinstance(parsed, list):
                raise ValueError("Список идентификаторов заявок должен быть массивом.")
            items = parsed
        else:
            items = [part.strip() for part in cleaned.split(",") if part.strip()]
    elif isinstance(raw, (list, tuple)):
        items = []
        for entry in raw:
            if isinstance(entry, str):
                items.extend(parse_request_ids(entry))
            else:
                items.append(entry)
    else:
        raise ValueError("Недопустимый формат идентификаторов заявок.")

    result: list[int] = []
    seen: set[int] = set()
    for item in items:
        if isinstance(item, bool):
            raise ValueError("Идентификатор заявки должен быть целым числом.")
        if isinstance(item, int):
            value = item
        elif isinstance(item, str) and item.isdigit():
            value = int(item)
        else:
            raise ValueError("Идентификатор заявки должен быть положительным целым числом.")
        if value <= 0:
            raise ValueError("Идентификатор заявки должен быть положительным целым числом.")
        if value in seen:
            raise ValueError("Идентификаторы заявок не должны повторяться.")
        seen.add(value)
        result.append(value)
    return tuple(result)


def _normalize_text(value: str | None) -> str | None:
    """Обрезает пробелы, переводит пустую строку в None и проверяет предел длины."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("Текст основания должен быть строкой.")
    cleaned = value.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_MANUAL_REASON_LENGTH:
        raise ValueError(f"Текст не должен превышать {MAX_MANUAL_REASON_LENGTH} символов.")
    return cleaned


def build_upload_origin(
    *,
    source_type: str = "manual",
    request_ids: object = None,
    reason: str | None = None,
    reason_language: str | None = None,
    operator_comment: str | None = None,
) -> UploadOrigin:
    """Строит и проверяет контракт UploadOrigin из полей формы рабочей станции."""
    normalized_type = (source_type or "manual").strip()
    if normalized_type not in ("manual", "agent_request"):
        raise ValueError("Недопустимый тип основания загрузки.")
    parsed_ids = parse_request_ids(request_ids)
    clean_reason = _normalize_text(reason)
    clean_comment = _normalize_text(operator_comment)
    clean_lang: str | None = None
    if normalized_type == "manual":
        if clean_reason is not None:
            lang = (reason_language or "ru").strip().lower()
            if lang not in ("ru", "en"):
                raise ValueError("Язык основания должен быть ru или en.")
            clean_lang = lang
    else:
        if clean_reason is not None:
            raise ValueError("Для загрузки по заявке текст основания заполняется сервером.")
        if reason_language is not None and reason_language.strip():
            # Для agent_request язык ручного основания не передаётся в манифест.
            pass
    try:
        return UploadOrigin(
            source_type=normalized_type,
            request_ids=parsed_ids,
            reason=clean_reason,
            reason_language=clean_lang,
            operator_comment=clean_comment,
        )
    except ValidationError as exc:
        raise ValueError("Некорректные параметры основания загрузки.") from exc


def origin_digest(origin: UploadOrigin | None) -> str:
    """Возвращает детерминированный SHA-256 основания для сверки при повторе и восстановлении."""
    if origin is None:
        return ""
    return hashlib.sha256(origin.model_dump_json().encode("utf-8")).hexdigest()


def requires_origin_capability(origin: UploadOrigin | None) -> bool:
    """Определяет, требуется ли поддержка сохранения оснований на сервере до отправки."""
    if origin is None:
        return False
    return (
        origin.source_type == "agent_request"
        or origin.reason is not None
        or origin.operator_comment is not None
    )
