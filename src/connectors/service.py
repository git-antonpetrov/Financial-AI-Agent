"""Запускает отдельный API-, MCP- или браузерный коннектор на закрытом сокете."""

from __future__ import annotations

import asyncio
import base64
import os
from pathlib import Path
import socket
import stat

from fastapi import FastAPI, HTTPException, Request, Response
import httpx
import uvicorn

from src.common.connector_wire import (
    KINDS,
    MAX_WIRE_BYTES,
    VerifiedCatalog,
    WireRequest,
    WireResult,
    decode_json,
    validate_payload,
    verify_catalog,
    verify_request,
)
from .drivers import browser_origins, call_driver


def read_catalog(path: Path, kind: str, key: str) -> tuple[bytes, VerifiedCatalog]:
    """Читает и проверяет один снимок. Замена файла выполняется издателем атомарно."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("Требуется обычный файл.")
        with path.open("rb") as source:
            raw = source.read(MAX_WIRE_BYTES + 1)
        return raw, verify_catalog(raw, kind, key)
    except FileNotFoundError:
        raise HTTPException(404, "catalog_absent") from None
    except (ValueError, OSError):
        raise HTTPException(503, "invalid_catalog") from None


async def parse_call(request: Request) -> WireRequest:
    """Ограничивает размер до разбора и не возвращает входные данные при отказе."""
    raw = bytearray()
    async for chunk in request.stream():
        if len(chunk) + len(raw) > MAX_WIRE_BYTES:
            raise HTTPException(413, "payload_too_large")
        raw.extend(chunk)
    try:
        return WireRequest.model_validate(decode_json(bytes(raw)))
    except ValueError:
        raise HTTPException(422, "invalid_request") from None


def create_app(kind: str, key: str, catalog: Path, drivers: Path, origin_setting: str = "") -> FastAPI:
    """Настраивает изолированный сервис одного типа с отдельным ключом доверия к каталогу."""
    if kind not in KINDS or len(base64.b64decode(key, validate=True)) != 32:
        raise ValueError("Требуются тип коннектора и открытый ключ Ed25519.")
    origins = browser_origins(origin_setting) if kind == "browser" else {}
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.get("/health")
    async def health() -> dict[str, str]:
        """Проверяет процесс независимо от наличия опубликованных инструментов."""
        return {"kind": kind, "status": "ok"}

    @app.get("/v1/list_tools")
    async def list_tools() -> Response:
        """Возвращает оригинал подписанного снимка, включая пустой каталог отзыва."""
        raw, _ = read_catalog(catalog, kind, key)
        return Response(raw, media_type="application/json")

    @app.get("/v1/describe_tool/{tool_id}")
    async def describe_tool(tool_id: str) -> dict:
        """Показывает описание актуального инструмента и отпечаток опубликованного каталога."""
        _, verified = read_catalog(catalog, kind, key)
        for tool in verified.catalog.tools:
            if tool.tool_id == tool_id and tool.enabled:
                return {"tool": tool.model_dump(), "digest": verified.digest}
        raise HTTPException(404, "tool_not_found")

    @app.post("/v1/{method}")
    async def dispatch(method: str, request: Request) -> WireResult:
        """Повторно проверяет полномочия по свежему каталогу перед единственной попыткой вызова."""
        call = await parse_call(request)
        _, verified = read_catalog(catalog, kind, key)
        try:
            tool = verify_request(verified, call, method)
        except ValueError:
            raise HTTPException(403, "operation_not_allowed") from None
        try:
            async with asyncio.timeout(12):
                result = await call_driver(drivers, kind, method, call, origins)
            if result.status == "succeeded":
                validate_payload(tool.output_schema, result.data)
            return result
        except (httpx.HTTPError, OSError, ValueError):
            # После отправки нельзя утверждать, что операция не исполнилась.
            raise HTTPException(502, "driver_outcome_unknown") from None

    return app


def serve(app: FastAPI, path: Path) -> None:
    """Привязывает UDS в приватном каталоге под блокировкой до завершения процесса."""
    import fcntl

    os.umask(0o077)
    info = path.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("У сокета должен быть отдельный приватный каталог владельца.")
    with path.with_suffix(".lock").open("a") as lock, socket.socket(socket.AF_UNIX) as sock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if path.is_socket():
            path.unlink()
        sock.bind(str(path))
        try:
            path.chmod(0o600)
            server = uvicorn.Server(uvicorn.Config(
                app, access_log=False, proxy_headers=False, server_header=False, ws="none",
                limit_concurrency=16, timeout_keep_alive=5, timeout_graceful_shutdown=15,
            ))
            server.run(sockets=[sock])
            if not server.started:
                raise SystemExit(1)
        finally:
            path.unlink(missing_ok=True)


def main() -> None:
    """Инициализирует коннектор без сетевого слушателя и без ключей подписи."""
    app = create_app(
        os.environ["CONNECTOR_KIND"], os.environ["AGENT_RUNTIME_CONNECTOR_KEY"],
        Path(os.environ.get("CONNECTOR_CATALOG", "/app/catalog/catalog.json")),
        Path(os.environ.get("CONNECTOR_DRIVER_DIR", "/app/drivers")),
        os.environ.get("CONNECTOR_BROWSER_ORIGINS", ""),
    )
    serve(app, Path(os.environ.get("CONNECTOR_SOCKET", "/app/run/connector.sock")))


if __name__ == "__main__":
    main()
