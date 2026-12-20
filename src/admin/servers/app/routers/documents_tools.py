"""Предоставляет маршруты проверки метаданных документов и анализа через LLM."""

import json
import os
import re
import sys

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from src.admin.servers.app.db import crud, schemas
from src.admin.servers.app.db.database import get_db
from src.admin.servers.app.security import CurrentUser, Permission, require_permission
from src.common.llm import default_llm_client
from src.common.llm.client import sanitize_llm_error_text
from src.common.logging import log_error, log_info

router = APIRouter(tags=["DocumentsTools"])


def _get_crud():
    """Возвращает модуль CRUD с учётом возможных тестовых подмен на app."""
    app_mod = sys.modules.get("src.admin.servers.app.app")
    return getattr(app_mod, "crud", crud) if app_mod is not None else crud


def _get_llm_client():
    """Возвращает клиент LLM с учётом возможных тестовых подмен на app."""
    app_mod = sys.modules.get("src.admin.servers.app.app")
    return getattr(app_mod, "default_llm_client", default_llm_client) if app_mod is not None else default_llm_client


RAG_DATA_MODEL_NAME = os.getenv("RAG_DATA_MODEL_NAME", "vertex_ai/gemini-4-hydrogen")
RAG_DATA_REASONING_EFFORT = os.getenv("RAG_DATA_REASONING_EFFORT", "low")


def _rag_completion_options(
    response_schema: type[schemas.LLMAnalyzeResponse | schemas.LLMRepealedResponse],
) -> dict[str, object]:
    """Возвращает параметры генерации, совместимые с выбранной моделью RAG."""
    if not RAG_DATA_MODEL_NAME.startswith("vertex_ai/gemini-4-"):
        return {"response_format": response_schema, "reasoning_effort": RAG_DATA_REASONING_EFFORT, "temperature": 0.0}

    thinking_level = RAG_DATA_REASONING_EFFORT.strip().upper()
    if thinking_level not in {"LOW", "MEDIUM", "HIGH", "XHIGH"}:
        raise ValueError("Для Gemini 4 настройка RAG_DATA_REASONING_EFFORT должна быть low, medium, high или xhigh.")

    # Каталог LiteLLM 1.83.7 не распознаёт поддержку reasoning_effort и response_format у Gemini 4.
    return {
        "extra_body": {
            "generationConfig": {
                "thinkingConfig": {"thinkingLevel": thinking_level},
                "responseMimeType": "application/json",
                "responseJsonSchema": response_schema.model_json_schema(),
            }
        }
    }


@router.post("/api/documents/check/md5", response_model=schemas.CheckHashResponse)
async def check_md5(
    req: schemas.CheckHashRequest,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.DOCUMENTS_READ)),
):
    log_info("Check MD5", f"Checking hash for file: {req.filename}")
    status_str = await _get_crud().check_md5(db, req.file_hash, req.filename, req.agent_name)
    return schemas.CheckHashResponse(status=status_str)


@router.post("/api/documents/check/date", response_model=schemas.CheckDateResponse)
async def check_date(
    req: schemas.CheckDateRequest,
    db: AsyncSession = Depends(get_db),
    current_admin: CurrentUser = Depends(require_permission(Permission.DOCUMENTS_READ)),
):
    log_info("Check Date", f"Checking date for system_name: {req.system_name}")
    status_str = await _get_crud().check_date_version(
        db, req.system_name, req.short_name, req.file_hash, req.filename, req.agent_name
    )
    return schemas.CheckDateResponse(status=status_str)


def extract_json_from_llm(result_text: str | None) -> dict | list:
    """
    Извлекает и парсит JSON из ответа LLM, даже если он содержит
    markdown-блоки (```json ... ```), теги рассуждений (<think>...) или поясняющий текст.
    """
    if not result_text or not result_text.strip():
        raise ValueError("Пустой ответ от LLM")

    # 1. Удаляет теги <think>...</think>, если они присутствуют
    cleaned = re.sub(r"<think>.*?</think>", "", result_text, flags=re.DOTALL).strip()

    # 2. Проверяет наличие markdown fenced block: ```json ... ``` или ``` ... ```
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", cleaned, re.IGNORECASE)
    if fence_match:
        content_candidate = fence_match.group(1).strip()
        try:
            return json.loads(content_candidate)
        except json.JSONDecodeError:
            pass

    # 3. Ищем самый внешний JSON-объект {...} или массив [...]
    start_brace = cleaned.find("{")
    start_bracket = cleaned.find("[")

    if start_brace != -1 and (start_bracket == -1 or start_brace < start_bracket):
        end_brace = cleaned.rfind("}")
        if end_brace != -1 and end_brace > start_brace:
            candidate = cleaned[start_brace : end_brace + 1]
            try:
                return json.loads(candidate)
            except json.JSONDecodeError:
                pass
    elif start_bracket != -1:
        end_bracket = cleaned.rfind("]")
        if end_bracket != -1 and end_bracket > start_bracket:
            candidate = cleaned[start_bracket : end_bracket + 1]
            try:
                return json.loads(candidate)
            except json.JSONDecodeError:
                pass

    # 4. В качестве fallback пытается распарсить очищенную строку напрямую
    return json.loads(cleaned)


@router.post("/api/llm/analyze", response_model=schemas.LLMAnalyzeResponse)
async def llm_analyze(
    req: schemas.LLMAnalyzeRequest,
    current_admin: CurrentUser = Depends(require_permission(Permission.DOCUMENTS_WRITE)),
) -> schemas.LLMAnalyzeResponse:
    """Возвращает системное и краткое имя нормативного документа."""
    system_prompt = """
    Проанализируй текст нормативного документа и извлеки параметры: system_name и short_name.
    Требования к формату:

    1. system_name:
       - Уникальное системное имя документа.
       - Должно содержать исключительно латинские буквы (a-z), цифры (0-9) и знак подчеркивания (_).
       - Запрещены пробелы, слеши (/), точки (.) и символы кириллицы.
       - При наличии кириллических символов использовать строгую транслитерацию на английский.
       - Формат: [тип_документа]_[номер_документа]_[дата_без_разделителей_ddmmyyyy]
       - Примеры:
         - "Федеральный Закон №115 от 01.01.2024" -> "fz_115_01012024"
         - "Письмо Банка России №123-И от 15.08.2023" -> "pismo_br_123_i_15082023"
         - "Приказ №1 от 05.02.2025" -> "prikaz_1_05022025"

    2. short_name:
       - Краткое наименование документа без даты на конце.
       - Формируется на основе system_name с отсечением суффикса даты.
       - Примеры:
         - "fz_115_01012024" -> "fz_115"
         - "pismo_br_123_i_15082023" -> "pismo_br_123_i"
    """

    prompt = system_prompt + "\n\nТЕКСТ ДЛЯ АНАЛИЗА:\n" + req.text[:15000]

    try:
        log_info("LLM", "Starting analyze request")
        response = await _get_llm_client().acompletion(
            model=RAG_DATA_MODEL_NAME,
            messages=[{"role": "user", "content": prompt}],
            **_rag_completion_options(schemas.LLMAnalyzeResponse),
        )

        result_text = response.choices[0].message.content
        parsed = extract_json_from_llm(result_text)
        if not isinstance(parsed, dict):
            raise ValueError(f"Ожидался JSON-объект, получен {type(parsed)}")
        return schemas.LLMAnalyzeResponse(**parsed)

    except Exception as e:
        log_error("LLM", f"Error in analyze: {sanitize_llm_error_text(e)}")
        raise HTTPException(status_code=500, detail="LLM Error") from None


@router.post("/api/llm/find_repealed", response_model=schemas.LLMRepealedResponse)
async def llm_find_repealed(
    req: schemas.LLMRepealedRequest,
    current_admin: CurrentUser = Depends(require_permission(Permission.DOCUMENTS_WRITE)),
) -> schemas.LLMRepealedResponse:
    """Возвращает краткие имена документов, отменяемых исходным документом."""
    system_prompt = """
    В тексте могут содержаться указания на отмену (утрату силы) старых нормативных актов.
    Твоя задача — найти все документы, которые ОТМЕНЯЮТСЯ (признаются утратившими силу) данным документом.
    Верни их в виде массива short_name (строгий транслит, только буквы, цифры, подчеркивания, без дат).

    ПРАВИЛА ИЗВЛЕЧЕНИЯ:
    1. Ищи фразы типа "Признать утратившим силу...", "Отменить..." и т.д.
    2. Извлекай тип документа и номер, превращай в транслит и соединяй через подчеркивание.
    3. Примеры:
       - Текст: "Признать утратившим силу Федеральный закон от 10.07.2002 № 86-ФЗ" -> short_name = "fz_86"
       - Текст: "Отменить Указание Банка России N 1234-У" -> short_name = "ukazanie_br_1234_u"
       - Текст: "Приказ Минфина России №10" -> short_name = "prikaz_minfina_10"
    4. Даты не включай в short_name!
    5. Если ничего не отменяется, верни пустой массив [].
    """

    text_to_analyze = "\n\n---\n\n".join(req.snippets)
    prompt = system_prompt + "\n\nФРАГМЕНТЫ ДЛЯ АНАЛИЗА:\n" + text_to_analyze

    try:
        log_info("LLM", "Starting find_repealed request")
        response = await _get_llm_client().acompletion(
            model=RAG_DATA_MODEL_NAME,
            messages=[{"role": "user", "content": prompt}],
            **_rag_completion_options(schemas.LLMRepealedResponse),
        )

        result_text = response.choices[0].message.content
        parsed = extract_json_from_llm(result_text)
        if isinstance(parsed, list):
            data = {"short_names": parsed}
        elif isinstance(parsed, dict):
            if "short_names" not in parsed and len(parsed) == 1:
                val = next(iter(parsed.values()))
                if isinstance(val, list):
                    data = {"short_names": val}
                else:
                    data = parsed
            else:
                data = parsed
        else:
            raise ValueError(f"Неожиданный формат данных от LLM: {type(parsed)}")
        return schemas.LLMRepealedResponse(**data)

    except Exception as e:
        log_error("LLM", f"Error in find_repealed: {sanitize_llm_error_text(e)}")
        raise HTTPException(status_code=500, detail="LLM Error") from None
