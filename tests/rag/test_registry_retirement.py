def test_external_registry_has_no_routes_permissions_or_new_tables():
    from src.admin.servers.app.app import app
    from src.admin.servers.shared.db.models import Base
    from src.admin.servers.app.security.rbac import Permission

    assert not {"agents", "agent_keys"}.intersection(Base.metadata.tables)
    assert not any(p.value.startswith(("agents:", "keys:")) for p in Permission)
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

    routes = {(route.path, method) for route in _iter_routes(app.routes) for method in getattr(route, "methods", ())}
    assert not any(path.startswith("/api/agents") for path, _ in routes)
    assert ("/api/agent-requests", "GET") in routes
    assert ("/api/agent-requests", "POST") not in routes
    assert ("/api/agent_requests", "POST") not in routes
