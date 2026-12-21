"""Предоставляет снимок мониторинга."""

from fastapi import APIRouter

from .dependencies import Client
from .reports import dashboard_report

router = APIRouter()


@router.get("/api/local/monitoring")
def local_monitoring(client: Client) -> dict:
    """Читает диагностический снимок вне цикла событий локального сервера."""
    return dashboard_report(client, "/api/monitoring")
