"""Принимает подписанные отчёты состояния рантайма и заявки на отсутствующие документы."""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from redis.exceptions import RedisError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from src.admin.servers.rag.api.signed import NO_STORE_HEADERS, read_request_body, sign_response, verified_request
from src.admin.servers.shared.db.database import get_db
from src.admin.servers.shared.db.models import AgentRequest, Document
from src.admin.servers.shared.db.rag_schemas import REPORT_KEY, REPORT_TTL, Core, RuntimeReport, Subgraph, Totals
from src.common.wire.rag import REPORT_PATH, REQUEST_PATH, SUBGRAPHS, TOPICS

_CORPUS = "main"

router = APIRouter(tags=["RAG Runtime"])

__all__ = ["Core", "RuntimeReport", "Subgraph", "Totals", "router"]


class TopicRequest(BaseModel):
    """Не допускает передачи произвольного обоснования из диалога."""

    model_config = ConfigDict(strict=True, extra="forbid")
    topic: str


@router.post(REPORT_PATH)
async def runtime_report(request: Request, db: Annotated[AsyncSession, Depends(get_db)]) -> Response:
    """Подтверждает доступ к таблице документов без извлечения текстов и сохраняет отчёт в Redis."""
    body = await read_request_body(request, 4096)
    nonce, canonical = await verified_request(request, body)
    now = datetime.now(UTC)
    try:
        report = RuntimeReport.model_validate_json(body)
        names = [item.name for item in report.subgraphs]
        if len(names) != len(set(names)) or not set(names).issubset(SUBGRAPHS):
            raise ValueError
        if report.started_at.tzinfo is None or report.started_at > now:
            raise ValueError
        for item in [report, *report.subgraphs]:
            if item.errors > item.processed or bool(item.processed) != (item.average_ms is not None):
                raise ValueError
    except ValueError:
        raise HTTPException(status_code=422, detail="Некорректный отчёт", headers=NO_STORE_HEADERS) from None
    await db.execute(select(Document.id).where(Document.agent_name == _CORPUS).limit(1))
    response = sign_response(JSONResponse({"ok": True}), nonce, canonical)
    core = Core(checked_at=now, **report.model_dump())
    redis_client = getattr(request.app.state, "redis", None)
    if redis_client is None:
        raise HTTPException(status_code=503, detail="Запись отчёта недоступна", headers=NO_STORE_HEADERS)
    try:
        saved = await run_in_threadpool(redis_client.setex, REPORT_KEY, REPORT_TTL, core.model_dump_json())
    except (OSError, RedisError):
        saved = False
    if not saved:
        raise HTTPException(status_code=503, detail="Запись отчёта недоступна", headers=NO_STORE_HEADERS)
    return response


@router.post(REQUEST_PATH)
async def suggest_document(request: Request, db: Annotated[AsyncSession, Depends(get_db)]) -> Response:
    """Сериализует конкурирующие заявки по теме и сохраняет одну ожидающую запись."""
    body = await read_request_body(request, 256)
    nonce, canonical = await verified_request(request, body)
    try:
        topic = TopicRequest.model_validate_json(body).topic
        if topic not in TOPICS:
            raise ValueError
    except ValueError:
        raise HTTPException(status_code=422, detail="Недопустимая тема", headers=NO_STORE_HEADERS) from None
    async with db.begin():
        if db.get_bind().dialect.name == "postgresql":
            await db.execute(select(func.pg_advisory_xact_lock(func.hashtext("rag-topic:" + topic))))
        pending = await db.execute(
            select(AgentRequest.id)
            .where(
                AgentRequest.agent_name == _CORPUS,
                AgentRequest.document_name_ru == topic,
                AgentRequest.status == "pending",
            )
            .limit(1)
        )
        if pending.first() is None:
            db.add(
                AgentRequest(
                    agent_name=_CORPUS,
                    document_name_ru=topic,
                    document_name_en=topic.replace("ФЗ", "FZ"),
                    justification_ru="Ядро не нашло выдержок по запросу с упоминанием закона.",
                    justification_en="The core found no excerpts for a query mentioning this law.",
                    status="pending",
                )
            )
    return sign_response(JSONResponse({"ok": True}), nonce, canonical)
