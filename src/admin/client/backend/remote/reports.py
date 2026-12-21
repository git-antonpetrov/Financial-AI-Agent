"""Получает отчёты мониторинга, каталога и истории."""

from .errors import RemoteClientError
from .session import RemoteAdminClient


def read_dashboard(
    client: RemoteAdminClient,
    path: str,
    params: dict[str, int | str] | None = None,
    search: str | None = None,
) -> dict:
    """Читает фиксированный отчёт по адресу входа и отбрасывает ответ после смены сеанса."""
    if search is not None and path == "/api/documents":
        path += "/search"
    elif search is not None or path not in {"/api/monitoring", "/api/documents", "/api/documents/history"}:
        raise ValueError("Неизвестный отчёт")
    response = client.request(
        "GET" if search is None else "POST",
        path,
        params=params,
        json=None if search is None else {"q": search},
    )
    if response.status_code == 200:
        report = response.json()
        if isinstance(report, dict):
            return report
    raise RemoteClientError("Сервер не вернул отчёт")
