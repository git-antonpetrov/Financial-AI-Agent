"""Проверяет готовность изолированного UDS-сервиса коннектора."""

import os

import httpx


def main() -> None:
    """Проверяет ответ запущенного типа коннектора без обращения к внешнему провайдеру."""
    address = os.environ.get("CONNECTOR_SOCKET", "/app/run/connector.sock")
    with httpx.Client(transport=httpx.HTTPTransport(uds=address), trust_env=False, timeout=2) as client:
        result = client.get("http://localhost/health")
        if result.status_code != 200 or result.json() != {"kind": os.environ["CONNECTOR_KIND"], "status": "ok"}:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
