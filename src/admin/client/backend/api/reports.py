"""Преобразует ошибки отчётов в безопасные ответы локального API."""

import requests
from fastapi import HTTPException

from ..remote import reports
from ..remote.errors import RemoteClientError, SessionExpiredError
from .dependencies import Client


def dashboard_report(
    client: Client,
    path: str,
    params: dict[str, int | str] | None = None,
    search: str | None = None,
) -> dict:
    """Передаёт только код отказа, скрывая тело ошибки, параметры и адрес сервера."""
    try:
        return reports.read_dashboard(client, path, params, search)
    except SessionExpiredError:
        raise HTTPException(status_code=401, detail="Session expired") from None
    except requests.HTTPError as exc:
        code = exc.response.status_code if exc.response is not None else 502
        raise HTTPException(status_code=code, detail="Report unavailable") from None
    except (RemoteClientError, requests.RequestException, ValueError):
        raise HTTPException(status_code=502, detail="Report unavailable") from None
