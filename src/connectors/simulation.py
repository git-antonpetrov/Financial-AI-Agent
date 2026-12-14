"""Предоставляет три временных операции чтения через отдельный драйвер учебного API.

Процесс запускается за API-коннектором и использует только существующие mTLS-клиенты.
Этот модуль не входит в образ коннекторов. Владелец берётся только из контекста вызова.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request

from src.agent_runtime.bank.http import HttpBankClient
from src.agent_runtime.digital.http import HttpDigitalClient
from src.agent_runtime.invest.http import HttpInvestClient
from src.common.connector_wire import WireRequest, WireResult, verify_request
from .service import parse_call, read_catalog, serve

_DOMAINS = {"simulation.accounts": "bank", "simulation.portfolio": "invest", "simulation.wallet": "digital"}


def read_snapshot(call: WireRequest) -> dict:
    """Читает только агрегаты или суммы владельца без передачи номеров и идентификаторов в ядро."""
    if call.provider_id != "simulation" or call.arguments or call.confirmed:
        raise ValueError("Требуется чтение учебного источника без аргументов.")
    if call.tool_id == "simulation.accounts":
        bank = HttpBankClient.from_env()
        if bank is not None:
            accounts = bank.get_analytics_accounts(call.client_id)
            return {"accounts": [{"balance": str(a.balance), "currency": a.currency} for a in accounts]}
    if call.tool_id == "simulation.portfolio":
        invest = HttpInvestClient.from_env()
        if invest is not None:
            portfolio = invest.get_portfolio(call.client_id)
            return {key: len(portfolio[key]) for key in ("deposits", "savings_accounts", "broker_accounts")}
    if call.tool_id == "simulation.wallet":
        digital = HttpDigitalClient.from_env()
        if digital is not None:
            return {"balance": digital.get_wallet(call.client_id)["balance"]}
    raise ValueError("Источник не подключён.")


def create_simulation_app(catalog: Path, key: str) -> FastAPI:
    """Повторно сверяет подписанный каталог и домен до чтения из симуляции."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.post("/v1/execute")
    async def execute(request: Request) -> WireResult:
        """Запрещает действия с эффектом, возвращает ошибку без содержимого внешнего ответа."""
        call = await parse_call(request)
        _, verified = read_catalog(catalog, "api", key)
        try:
            tool = verify_request(verified, call, "execute")
        except ValueError:
            raise HTTPException(403, "operation_not_allowed") from None
        if tool.effect != "read" or _DOMAINS.get(tool.tool_id) != tool.domain:
            raise HTTPException(403, "operation_not_allowed")
        try:
            data = await asyncio.to_thread(read_snapshot, call)
        except Exception:
            raise HTTPException(502, "source_unavailable") from None
        return WireResult(operation_id=call.operation_id, status="succeeded", data=data)

    return app


if __name__ == "__main__":
    serve(
        create_simulation_app(Path("/app/catalog/catalog.json"), os.environ["AGENT_RUNTIME_CONNECTOR_KEY"]),
        Path("/app/drivers/simulation.sock"),
    )
