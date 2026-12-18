"""Преобразует разрешённый вызов в протокол локального исполнителя выбранного типа.

Драйвер сопоставляет утверждённый tool_id со своим списком допустимых операций.
Его Unix-сокет задаётся подписанным provider_id в отдельном томе данного типа.
Ни пользователь, ни модель не управляют адресом, методом RPC или сценарием.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import stat
from typing import Any

import httpx

from src.common.connector_wire import MAX_WIRE_BYTES, WireRequest, WireResult, canonical_json, decode_json


def browser_origins(setting: str) -> dict[str, str]:
    """Проверяет локальный список HTTPS-источников без путей, параметров и учётных данных."""
    origins = decode_json((setting or "{}").encode())
    for origin in origins.values():
        if not isinstance(origin, str) or not re.fullmatch(
            r"https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", origin
        ):
            raise ValueError("Некорректный источник браузерного сценария.")
    return origins


def driver_envelope(
    kind: str, method: str, request: WireRequest, origins: dict[str, str],
) -> tuple[str, dict[str, Any]]:
    """Формирует команду без подстановки аргументов в пути, имена методов и источники."""
    data = request.model_dump()
    if kind == "api":
        return f"/v1/{method}", data
    if kind == "mcp":
        # Промежуточный драйвер отличает сверку и отмену от исполнения по _meta.method.
        # Внешнему MCP передаётся только подготовленный вызов разрешённого инструмента.
        args = data.pop("arguments")
        return "/mcp", {
            "jsonrpc": "2.0", "id": request.operation_id, "method": "tools/call",
            "params": {"name": request.tool_id, "arguments": args, "_meta": {"method": method, "request": data}},
        }
    if kind == "browser" and request.provider_id in origins:
        return "/v1/scenario", {
            "origin": origins[request.provider_id], "scenario": request.tool_id, "method": method, "request": data,
        }
    raise ValueError("Для такого провайдера нет разрешённого сценария.")


def parse_response(raw: bytes, kind: str, operation_id: str) -> WireResult:
    """Проверяет корреляцию и принимает только структурированные данные локального драйвера."""
    body = decode_json(raw)
    if kind == "mcp":
        result = body.get("result")
        if (
            body.get("jsonrpc") != "2.0" or body.get("id") != operation_id or "error" in body
            or not isinstance(result, dict) or result.get("isError", False) is not False
        ):
            raise ValueError("Драйвер не подтвердил исход вызова.")
        body = result.get("structuredContent")
    outcome = WireResult.model_validate(body)
    if outcome.operation_id != operation_id or (outcome.status != "succeeded" and outcome.data):
        raise ValueError("Ответ не соответствует вызову.")
    return outcome


async def call_driver(
    directory: Path, kind: str, method: str, request: WireRequest, origins: dict[str, str],
) -> WireResult:
    """Обращается к закрытому сокету без перенаправлений, автоматического повтора и распаковки."""
    if kind == "api" and request.provider_id in {"rag", "tavily"}:
        directory = directory.parent / request.provider_id
    address = directory / f"{request.provider_id}.sock"
    info = address.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Небезопасный сокет исполнителя.")
    path, message = driver_envelope(kind, method, request, origins)
    body = canonical_json(message)
    if len(body) > MAX_WIRE_BYTES:
        raise ValueError("Превышен размер запроса к драйверу.")
    transport = httpx.AsyncHTTPTransport(uds=str(address), retries=0)
    async with httpx.AsyncClient(transport=transport, trust_env=False, timeout=10) as client:
        async with client.stream(
            "POST", "http://localhost" + path, content=body,
            headers={"Content-Type": "application/json", "Accept-Encoding": "identity"},
        ) as response:
            if response.status_code != 200 or response.headers.get("Content-Encoding", "identity") != "identity":
                raise ValueError("Драйвер не вернул результат.")
            raw = bytearray()
            async for chunk in response.aiter_raw():
                if len(raw) + len(chunk) > MAX_WIRE_BYTES:
                    raise ValueError("Превышен размер ответа исполнителя.")
                raw.extend(chunk)
            return parse_response(bytes(raw), kind, request.operation_id)
