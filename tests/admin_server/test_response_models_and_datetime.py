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

    from src.admin.servers.app.app import app

    def _iter_routes(route_list):
        for route in route_list:
            subroutes = getattr(route, "routes", None)
            if subroutes is None:
                orig = getattr(route, "original_router", None)
                subroutes = getattr(orig, "routes", None) if orig is not None else None
            if subroutes is not None:
                yield from _iter_routes(subroutes)
            else:
                yield route

    routes = {}
    for route in _iter_routes(app.routes):
        if hasattr(route, "methods"):
            for method in route.methods:
                routes[(route.path, method)] = route

    assert routes[("/login", "POST")].response_model.__name__ == "TokenResponse"

    assert routes[("/api/v1/rag/documents", "POST")].response_model.__name__ == "RAGDocumentResponse"
    assert routes[("/api/agent-requests/approve", "POST")].response_model.__name__ == "BatchActionResponse"
    assert routes[("/api/agent-requests/reject", "POST")].response_model.__name__ == "BatchActionResponse"
