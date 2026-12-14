def test_external_registry_has_no_routes_permissions_or_new_tables(monkeypatch):
    monkeypatch.syspath_prepend("src/admin_server/fastapi")
    from db.models import Base
    from rbac import Permission
    from server import app

    assert not {"agents", "agent_keys"}.intersection(Base.metadata.tables)
    assert not any(p.value.startswith(("agents:", "keys:")) for p in Permission)
    routes = {(route.path, method) for route in app.routes for method in getattr(route, "methods", ())}
    assert not any(path.startswith("/api/agents") for path, _ in routes)
    assert ("/api/agent-requests", "GET") in routes
    assert ("/api/agent-requests", "POST") not in routes
    assert ("/api/agent_requests", "POST") not in routes
