"""Проверяет модели ответов административного API."""


def test_admin_server_response_models():
    """
    Проверяет, что ключевые маршруты в admin_server имеют определенные response_model.
    """
    import sys
    from unittest.mock import MagicMock
    for mod in ["redis", "minio", "litellm", "asyncpg"]:
        if mod not in sys.modules:
            sys.modules[mod] = MagicMock()

    import os
    admin_dir = os.path.abspath("src/admin_server")
    fastapi_dir = os.path.abspath("src/admin_server/fastapi")
    if admin_dir not in sys.path:
        sys.path.insert(0, admin_dir)
    if fastapi_dir not in sys.path:
        sys.path.insert(0, fastapi_dir)

    from src.admin_server.fastapi.server import app

    routes = {}
    for route in app.routes:
        if hasattr(route, "methods"):
            for method in route.methods:
                routes[(route.path, method)] = route

    assert routes[("/login", "POST")].response_model.__name__ == "TokenResponse"
    assert routes[("/api/config/contentai", "GET")].response_model.__name__ == "ContentAiConfigResponse"
    assert routes[("/api/v1/rag/documents", "POST")].response_model.__name__ == "RAGDocumentResponse"
    assert routes[("/api/agent-requests/approve", "POST")].response_model.__name__ == "BatchActionResponse"
    assert routes[("/api/agent-requests/reject", "POST")].response_model.__name__ == "BatchActionResponse"
