"""Строит топологию сетей Docker и маршрутов на основе снимка мониторинга и справочника связей."""

from typing import Any

from .validation import parse_iso_datetime

OUTSIDE_NETWORK = "_outside"
NETWORK_PRIORITY = (
    "edge_net",
    "admin_net",
    "agent_runtime_net",
    "connectors_net",
    "rag_api_net",
    "runtime_pg_net",
    "data_net",
    "vertex_net",
    "pki_net",
)
_PRIORITY_INDEX = {name: index for index, name in enumerate(NETWORK_PRIORITY)}


def _is_int(value: Any) -> bool:
    """Проверяет, что значение является целым числом, исключая булевы значения."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_service_fault(service: dict[str, Any]) -> bool:
    """Определяет неисправность контейнера с учётом штатного однократного завершения root-ca."""
    if service.get("health") == "unhealthy":
        return True
    if service.get("state") == "running":
        return False
    return not (
        service.get("service") == "root-ca"
        and service.get("state") == "exited"
        and service.get("exit_code") == 0
    )


def read_network_catalog(value: Any) -> list[dict[str, Any]] | None:
    """Проверяет справочник документированных связей и отбрасывает несовместимые данные."""
    if not isinstance(value, list) or len(value) > 160:
        return None
    validated: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            return None
        origin = item.get("from")
        target = item.get("to")
        network = item.get("network")
        port = item.get("port")
        boundary = item.get("boundary")
        if not isinstance(origin, str) or not origin.strip() or not isinstance(target, str) or not target.strip():
            return None
        if (network is None) != (port is None):
            return None
        if network is not None and not isinstance(network, str):
            return None
        if port is not None and (not _is_int(port) or not 1 <= port <= 65535):
            return None
        if boundary is not None and boundary not in {"ingress", "egress"}:
            return None
        if boundary is not None and port is None:
            return None
        validated.append(item)
    return validated


def _node_id(network: str | None, container: str, *, external: bool = False, ingress: bool = False) -> str:
    """Формирует стабильный идентификатор узла на карте топологии."""
    if external:
        direction = "ingress" if ingress else "egress"
        return f"{OUTSIDE_NETWORK}:{direction}:{container}"
    if network is None:
        return f"isolated:{container}"
    return f"{network}:{container}"


def _make_node(
    network: str | None,
    service: dict[str, Any],
    *,
    external: bool = False,
    ingress: bool = False,
    label_ru: str | None = None,
    label_en: str | None = None,
) -> dict[str, Any]:
    """Создаёт представление одного интерфейса контейнера или внешнего узла."""
    container = str(service.get("container", ""))
    return {
        "id": _node_id(network, container, external=external, ingress=ingress),
        "network": network,
        "service": str(service.get("service", "")),
        "container": container,
        "state": str(service.get("state", "")),
        "health": str(service.get("health", "none")),
        "restarts": int(service.get("restarts", 0) or 0),
        "exit_code": service.get("exit_code"),
        "logs_available": bool(service.get("logs_available", False)),
        "fault": False if external else is_service_fault(service),
        "external": external,
        "ingress": ingress,
        "label_ru": label_ru,
        "label_en": label_en,
    }


def _is_socket_endpoint(node: dict[str, Any]) -> bool:
    """Выбирает единственное представление контейнера для связи через Unix-сокет."""
    service = node["service"]
    network = node["network"]
    if service == "agent-runtime":
        return network == "agent_runtime_net"
    if service == "app-server":
        return network == "admin_net"
    return network is None


def _route_dict(
    origin: dict[str, Any],
    destination: dict[str, Any],
    *,
    port: int | None,
    observed: int,
    sample_expected: bool,
    reference: dict[str, Any] | None,
) -> dict[str, Any]:
    """Собирает описание направленного маршрута, сохраняя серверный флаг expected."""
    documented = reference is not None
    if observed > 0:
        expected = bool(sample_expected)
        tone = "observed_expected" if expected else "observed_unexpected"
    else:
        expected = True
        tone = "documented_only"
    return {
        "from_id": origin["id"],
        "to_id": destination["id"],
        "from_service": origin["service"],
        "to_service": destination["service"],
        "from_container": origin["container"],
        "to_container": destination["container"],
        "from_network": origin["network"],
        "to_network": destination["network"],
        "port": port,
        "observed": observed,
        "expected": expected,
        "documented": documented,
        "protocol": reference.get("protocol") if reference is not None else None,
        "ru": reference.get("ru") if reference is not None else None,
        "en": reference.get("en") if reference is not None else None,
        "boundary": reference.get("boundary") if reference is not None else None,
        "tone": tone,
    }


def build_topology(report: dict[str, Any]) -> dict[str, Any]:
    """Объединяет снимок Docker и справочник связей без дорисовывания недоступных сегментов."""
    status = str(report.get("status", "unavailable"))
    stale = status == "stale"
    snapshot = report.get("snapshot")
    catalog = read_network_catalog(report.get("network_catalog"))
    catalog_available = catalog is not None

    if snapshot is None:
        return {
            "available": False,
            "status": status,
            "stale": stale,
            "captured_at": None,
            "tcp_status": None,
            "partial_tcp": False,
            "unattributed_tcp": None,
            "unexpected_links_count": 0,
            "catalog_available": catalog_available,
            "has_observed_links": False,
            "enclave_active": False,
            "zones": [],
            "routes": [],
        }

    networks: list[dict[str, Any]] = snapshot["networks"]
    services_list: list[dict[str, Any]] = snapshot["services"]
    known_networks = {str(net["name"]) for net in networks}

    ordered_networks = sorted(
        networks,
        key=lambda net: (_PRIORITY_INDEX.get(str(net["name"]), len(NETWORK_PRIORITY)), str(net["name"])),
    )

    zones: list[dict[str, Any]] = []
    for net in ordered_networks:
        net_name = str(net["name"])
        members = sorted(
            (svc for svc in services_list if net_name in (svc.get("networks") or ())),
            key=lambda svc: str(svc.get("container", "")),
        )
        zones.append(
            {
                "name": net_name,
                "kind": "network",
                "internal": bool(net.get("internal", False)),
                "subnets": list(net.get("subnets") or ()),
                "nodes": [_make_node(net_name, svc) for svc in members],
            }
        )

    detached_issuer: dict[str, Any] | None = None
    pki_index = next((idx for idx, zone in enumerate(zones) if zone["name"] == "pki_net"), -1)
    if pki_index >= 0 and not any(node["service"] == "root-ca" for node in zones[pki_index]["nodes"]):
        issuer = next((svc for svc in services_list if svc.get("service") == "root-ca"), None)
        issuer_networks = set(issuer.get("networks") or ()) if issuer is not None else set()
        if issuer is None or (issuer.get("state") != "running" and not (issuer_networks & known_networks)):
            detached_issuer = issuer
            planned = (
                issuer
                if issuer is not None
                else {
                    "service": "root-ca",
                    "container": "root-ca",
                    "state": "missing",
                    "health": "none",
                    "restarts": 0,
                    "networks": [],
                    "logs_available": False,
                    "exit_code": None,
                }
            )
            zones[pki_index]["nodes"].append(_make_node("pki_net", planned))

    isolated_services = sorted(
        (
            svc
            for svc in services_list
            if svc is not detached_issuer and not (set(svc.get("networks") or ()) & known_networks)
        ),
        key=lambda svc: str(svc.get("container", "")),
    )
    if isolated_services:
        zones.append(
            {
                "name": None,
                "kind": "isolated",
                "internal": None,
                "subnets": [],
                "nodes": [_make_node(None, svc) for svc in isolated_services],
            }
        )

    running_nodes = [
        node for zone in zones for node in zone["nodes"] if node["state"] == "running"
    ]
    by_interface: dict[tuple[str | None, str], list[dict[str, Any]]] = {}
    by_service: dict[str, list[dict[str, Any]]] = {}
    for node in running_nodes:
        by_interface.setdefault((node["network"], node["container"]), []).append(node)
        by_service.setdefault(node["service"], []).append(node)

    # Ключ маршрута: (from_id, to_id, port) -> (origin, destination, observed, sample_expected, reference).
    route_map: dict[
        tuple[str, str, int | None],
        tuple[dict[str, Any], dict[str, Any], int, bool, dict[str, Any] | None],
    ] = {}

    unexpected_links_count = 0
    has_incomplete_attribution = False
    for sample in snapshot["links"]:
        connections = int(sample["connections"])
        if sample.get("expected") is False:
            unexpected_links_count += connections
        src_net = sample.get("source_network")
        dst_net = sample.get("target_network")
        src_container = sample.get("source_container")
        dst_container = sample.get("target_container")
        if src_net is None or dst_net is None or src_container is None or dst_container is None:
            has_incomplete_attribution = True
            continue
        port = int(sample["port"])
        sample_expected = bool(sample.get("expected", False))
        for origin in by_interface.get((src_net, src_container), ()):
            for destination in by_interface.get((dst_net, dst_container), ()):
                key = (origin["id"], destination["id"], port)
                existing = route_map.get(key)
                prev_count = existing[2] if existing is not None else 0
                merged_expected = sample_expected if existing is None else (existing[3] and sample_expected)
                route_map[key] = (
                    origin,
                    destination,
                    prev_count + connections,
                    merged_expected,
                    None,
                )

    external_nodes: dict[tuple[str, bool], dict[str, Any]] = {}
    for reference in catalog or ():
        boundary = reference.get("boundary")
        ref_port = reference.get("port")
        ref_net = reference.get("network")
        if boundary in {"ingress", "egress"}:
            ingress = boundary == "ingress"
            service_name = str(reference["to"] if ingress else reference["from"])
            outside_name = str(reference["from"] if ingress else reference["to"])
            for node in by_service.get(service_name, ()):
                if node["network"] != ref_net:
                    continue
                ext_key = (outside_name, ingress)
                endpoint = external_nodes.get(ext_key)
                if endpoint is None:
                    endpoint = _make_node(
                        OUTSIDE_NETWORK,
                        {
                            "service": outside_name,
                            "container": outside_name,
                            "state": "",
                            "health": "none",
                            "restarts": 0,
                            "logs_available": False,
                        },
                        external=True,
                        ingress=ingress,
                        label_ru=reference.get("label_ru"),
                        label_en=reference.get("label_en"),
                    )
                    external_nodes[ext_key] = endpoint
                origin, destination = (endpoint, node) if ingress else (node, endpoint)
                key = (origin["id"], destination["id"], ref_port)
                route_map[key] = (origin, destination, 0, True, reference)
            continue

        from_candidates = [
            node
            for node in by_service.get(str(reference["from"]), ())
            if (_is_socket_endpoint(node) if ref_port is None else node["network"] == ref_net)
        ]
        to_candidates = [
            node
            for node in by_service.get(str(reference["to"]), ())
            if node["network"] == ref_net
        ]
        for origin in from_candidates:
            for destination in to_candidates:
                key = (origin["id"], destination["id"], ref_port)
                existing = route_map.get(key)
                observed = existing[2] if existing is not None else 0
                sample_expected = existing[3] if existing is not None else False
                route_map[key] = (origin, destination, observed, sample_expected, reference)

    if external_nodes:
        zones.append(
            {
                "name": OUTSIDE_NETWORK,
                "kind": "outside",
                "internal": None,
                "subnets": [],
                "nodes": list(external_nodes.values()),
            }
        )

    routes = [
        _route_dict(
            origin,
            destination,
            port=key[2],
            observed=observed,
            sample_expected=sample_expected,
            reference=reference,
        )
        for key, (origin, destination, observed, sample_expected, reference) in route_map.items()
    ]
    routes.sort(
        key=lambda edge: (
            edge["from_container"],
            edge["to_container"],
            edge["from_network"] or "",
            edge["to_network"] or "",
            -1 if edge["port"] is None else edge["port"],
        )
    )

    tcp_status = str(snapshot["tcp_status"])
    enclave = snapshot.get("enclave")
    enclave_active = isinstance(enclave, dict) and enclave.get("mode") == "gramine-direct"
    parsed_captured = parse_iso_datetime(snapshot.get("captured_at"))
    captured_at = parsed_captured.isoformat() if parsed_captured is not None else None

    return {
        "available": True,
        "status": status,
        "stale": stale,
        "captured_at": captured_at,
        "tcp_status": tcp_status,
        "partial_tcp": tcp_status == "partial" or has_incomplete_attribution,
        "unattributed_tcp": snapshot.get("unattributed_tcp"),
        "unexpected_links_count": unexpected_links_count,
        "catalog_available": catalog_available,
        "has_observed_links": any(route["observed"] > 0 for route in routes),
        "enclave_active": enclave_active,
        "zones": zones,
        "routes": routes,
    }
