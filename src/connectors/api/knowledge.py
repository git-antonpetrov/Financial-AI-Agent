"""Запускает один драйвер чтения за приватным сокетом API-коннектора."""

import os
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from fastapi import FastAPI, HTTPException, Request, Response
import httpx
from fastapi.concurrency import run_in_threadpool

from src.common.wire.connector import MAX_WIRE_BYTES, WireResult, canonical_json, validate_payload, verify_request
from .rag_driver import RagDriver
from ..service import parse_call, read_catalog, serve
from .web_driver import WebDriver


def create_app(provider: str, key: str, catalog: Path, driver: RagDriver | WebDriver) -> FastAPI:
    """Сверяет каждую команду с подписанным снимком и областью конкретного драйвера."""
    prefix = {"rag": "rag_", "tavily": "web_"}[provider]
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.get("/health")
    def health() -> dict[str, str]:
        """Проверяет доступность сокета без обращения к поставщику."""
        return {"kind": provider, "status": "ok"}

    @app.post("/v1/execute")
    async def execute(request: Request) -> Response:
        """Отклоняет устаревшие права, неподдерживаемый метод и избыточный ответ."""
        call = await parse_call(request)
        _, verified = read_catalog(catalog, "api", key)
        try:
            tool = verify_request(verified, call, "execute")
            if (
                tool.domain != "knowledge" or tool.provider_id != provider
                or not tool.knowledge_action or not tool.knowledge_action.startswith(prefix)
            ):
                raise ValueError
        except ValueError:
            raise HTTPException(403, "operation_not_allowed") from None
        try:
            data = await run_in_threadpool(driver.execute, tool.knowledge_action, call.arguments)
            validate_payload(tool.output_schema, data)
            result = WireResult(operation_id=call.operation_id, status="succeeded", data=data)
            raw = canonical_json(result.model_dump())
            if len(raw) > MAX_WIRE_BYTES:
                raise ValueError
            return Response(raw, media_type="application/json")
        except (
            ValueError, TypeError, LookupError, AttributeError, RecursionError, InvalidSignature,
            UnsupportedAlgorithm, httpx.HTTPError, OSError,
        ):
            raise HTTPException(502, "source_unavailable") from None

    return app


def main() -> None:
    """Читает только секреты выбранного драйвера."""
    provider = sys.argv[1]
    driver = RagDriver.from_volume() if provider == "rag" else WebDriver(os.getenv("TAVILY_API_KEY", ""))
    app = create_app(
        provider, os.environ["AGENT_RUNTIME_CONNECTOR_KEY"],
        Path(os.environ.get("CONNECTOR_CATALOG", "/app/catalog/catalog.json")), driver,
    )
    serve(app, Path("/app/run") / f"{provider}.sock")


if __name__ == "__main__":
    main()
