from pathlib import Path
import re
import shutil
import subprocess

import pytest
import yaml


def test_knowledge_driver_isolation() -> None:
    """Сверяет отдельные сети, сокеты и ключи двух драйверов знаний."""
    config = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
    services = config["services"]
    assert config["networks"]["rag_driver_net"]["internal"]
    assert services["connector-api"]["network_mode"] == "none"
    assert services["rag-driver"]["networks"] == ["rag_driver_net"]
    assert services["tavily-driver"]["networks"] == ["tavily_net"]
    for name, service in services.items():
        volumes = service.get("volumes", [])
        assert ("rag_driver_net" in service.get("networks", [])) == (name in {"caddy", "rag-driver"})
        assert ("tavily_net" in service.get("networks", [])) == (name == "tavily-driver")
        assert ("TAVILY_API_KEY" in str(service.get("environment", []))) == (name == "tavily-driver")
        assert any(str(v).startswith("rag_driver_certs:") for v in volumes) == (name in {"root-ca", "rag-driver"})
        for provider in ("rag", "tavily"):
            mounted = any(str(v).startswith(f"{provider}_driver_socket:") for v in volumes)
            assert mounted == (name in {"connector-api", f"{provider}-driver"})


def test_document_worker_isolation() -> None:
    """Ограничивает воркер внутренней сетью, собственными ролями и временным диском."""
    root = Path(__file__).resolve().parents[2]
    services = yaml.safe_load((root / "docker-compose.yml").read_text("utf-8"))["services"]
    worker = services["document-worker"]
    assert worker["networks"] == ["data_net"]
    assert worker["read_only"] and worker["cap_drop"] == ["ALL"]
    assert worker["user"] == "10001:10001" and "ports" not in worker
    assert all(volume.endswith(":ro") for volume in worker["volumes"])
    assert "size=1g" in worker["tmpfs"][0]
    assert worker["mem_limit"] == worker["memswap_limit"] == "3584m"
    env = dict(item.split("=", 1) for item in worker["environment"])
    assert env["POSTGRES_USER"] == "document_app"
    assert env["MINIO_ACCESS_KEY"] == "document-worker"
    assert "REDIS_DOCUMENT_PASSWORD" in env["REDIS_PASSWORD"]
    assert not {"GOOGLE_APPLICATION_CREDENTIALS", "CHROMA_AUTH_TOKEN", "MINIO_ROOT_PASSWORD"}.intersection(env)
    assert "user document_app reset on #%s ~document_jobs -@all" in services["redis"]["command"][-1]


def test_storage_services_and_application_roles() -> None:
    """Проверяет изоляцию хранилищ и передачу только собственных паролей прикладным ролям."""
    root = Path(__file__).resolve().parents[2]
    compose = yaml.safe_load((root / "docker-compose.yml").read_text("utf-8"))
    services = compose["services"]
    retired = {"bank-worker", "digital-worker", "invest-worker", "simulation-api", "simulations-seeder"}
    assert retired.isdisjoint(services)
    assert "simulation_net" not in compose["networks"]
    postgres = services["postgres-db"]
    assert postgres["networks"] == ["data_net", "runtime_pg_net"]
    assert postgres["environment"]["POSTGRES_DB"] == "admin_db"
    assert "./src/agent_runtime/storage/migrations:/runtime-migrations:ro" in postgres["volumes"]
    assert any((root / "src/agent_runtime/storage/migrations").glob("*.sql"))
    assert "./src/infra/storage/postgres/document_registry.sql:/docker-entrypoint-initdb.d/document_registry.sql.inc:ro" in (
        postgres["volumes"]
    )
    assert services["chromadb"]["volumes"] == ["chroma_data:/data"]
    for setting in (
        "log_min_error_statement=panic", "log_statement=none",
        "log_parameter_max_length_on_error=0", "log_error_verbosity=terse",
    ):
        assert setting in postgres["command"]
    assert all(
        "RUNTIME_DB_PASSWORD" not in str(svc.get("environment"))
        for name, svc in services.items() if name not in {"postgres-db", "agent-runtime"}
    )
    assert compose["networks"]["runtime_pg_net"]["internal"] is True
    assert compose["networks"]["runtime_pg_net"]["ipam"]["config"] == [{"subnet": "10.90.50.0/24"}]
    assert {name for name, svc in services.items() if "runtime_pg_net" in svc.get("networks", [])} == {
        "postgres-db", "agent-runtime"
    }
    for service in ("minio", "redis", "chromadb", "pgadmin"):
        assert services[service]["networks"] == ["data_net"]
    for name, role, password in (
        ("admin-server", "admin_app", "ADMIN_DB_PASSWORD"),
        ("vector-worker", "vector_app", "VECTOR_DB_PASSWORD"),
    ):
        env = dict(item.split("=", 1) for item in services[name]["environment"])
        assert env["POSTGRES_USER"] == role
        assert env["POSTGRES_DB"] == "admin_db"
        assert "RUNTIME_DB_PASSWORD" not in str(env)
        assert env["POSTGRES_PASSWORD"] == "${" + password + ":?" + password + " is required}"
        assert {"MINIO_KMS_SECRET_KEY", "ROOT_CA_PASSPHRASE", "POSTGRES_SUPERUSER"}.isdisjoint(env)
        assert "env_file" not in services[name]
        assert env["POSTGRES_SSLMODE"] == "verify-full"
        for flag in ("MINIO_SECURE", "REDIS_SSL", "CHROMA_ENVELOPE_ENCRYPTION_ENABLED", "MINIO_SSE_ENABLED"):
            assert env[flag] == "true"
        assert env["CHROMA_ENVELOPE_KEY"] == "${CHROMA_ENVELOPE_KEY:-}"
        if name == "vector-worker":
            assert env["REDIS_PASSWORD"] == "${REDIS_VECTOR_PASSWORD:?REDIS_VECTOR_PASSWORD is required}"
        else:
            assert "REDIS_VECTOR_PASSWORD" not in env["REDIS_PASSWORD"]
    assert services["vector-worker"]["depends_on"]["admin-server"]["condition"] == "service_healthy"
    assert "agent_runtime_certs:/legacy-runtime:ro" in services["root-ca"]["volumes"]
    for name, service in services.items():
        if name != "root-ca":
            assert not any(v.startswith("agent_runtime_certs:") for v in service.get("volumes", []))
    assert "agent_runtime_rag_certs:/app/certs:ro" in services["agent-runtime"]["volumes"]


def test_docker_compose_zero_trust_in_transit_encryption():
    """
    Проверяет, что docker-compose.yml полностью сконфигурирован под Zero-Trust:
    1. postgres-db запускается с ssl=on и примонтированными сертификатами;
    2. redis запускается с --tls-port 6379, --port 0 и сертификатами;
    3. minio монтирует certs/minio в /root/.minio/certs;
    4. admin-server, vector-worker монтируют /certs и имеют включенный TLS.
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]

    # 1. PostgreSQL
    pg = services["postgres-db"]
    pg_command = pg.get("command", "")
    if isinstance(pg_command, list):
        pg_command = " ".join(str(part) for part in pg_command)
    assert "ssl=on" in pg_command
    assert "ssl_cert_file=/certs/postgres.crt" in pg_command
    assert "postgres-wrapper.sh" in " ".join(pg.get("entrypoint", []))
    assert any("postgres_certs:/certs:ro" in v or "certs_data:/certs:ro" in v for v in pg.get("volumes", []))

    # 2. Redis
    redis_svc = services["redis"]
    redis_cmd = " ".join(redis_svc["command"])
    assert "--tls-port 6379" in redis_cmd
    assert "--tls-protocols TLSv1.3" in redis_cmd
    assert "--port 0" in redis_cmd
    assert "user vector_app reset on" in redis_cmd
    assert "~document_tasks ~document_tasks_processing -@all +ping +rpoplpush +blmove +brpoplpush +lrem" in redis_cmd
    assert "--requirepass" not in redis_cmd
    assert "--tls-cert-file /certs/redis.crt" in redis_cmd
    assert any("redis_certs:/certs:ro" in v or "certs_data:/certs:ro" in v for v in redis_svc.get("volumes", []))

    # 3. MinIO
    minio_svc = services["minio"]
    assert any("minio_certs:/certs:ro" in v or "certs_data:/certs:ro" in v for v in minio_svc.get("volumes", []))
    assert "--certs-dir /certs/minio" in minio_svc.get("command", "")

    # 4. Клиентские сервисы с изолированными томами PKI (SEC-02)
    admin_vols = services["admin-server"].get("volumes", [])
    assert any("admin_certs:/certs:ro" in v for v in admin_vols), "admin-server должен монтировать admin_certs:/certs:ro"

    assert "CRL_PATH=/certs/ca.crl" in services["admin-server"].get("environment", [])

    for s_name in ["vector-worker"]:
        svc_vols = services[s_name].get("volumes", [])
        assert any("ca_public:/certs:ro" in v for v in svc_vols), f"{s_name} должен монтировать ca_public:/certs:ro"


def test_docker_compose_root_ca_service_and_pki_network():
    """
    Проверяет сервис root-ca в docker-compose.yml:
    - Сборка на базе src/pki/Dockerfile;
    - Изоляция в подсети pki_net;
    - Монтирование тома root_ca_data:/data/ca и certs_data:/shared_certs;
    - restart: 'no' (разовая инициализация при bootstrap).
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    assert "root-ca" in services, "Сервис root-ca должен быть объявлен в docker-compose.yml"

    ca_svc = services["root-ca"]
    assert ca_svc.get("build", {}).get("dockerfile") == "src/pki/Dockerfile"
    assert ca_svc.get("container_name") == "root-ca-service"
    assert ca_svc.get("restart") == "no"
    assert ca_svc.get("networks") == ["pki_net"]

    vols = ca_svc.get("volumes", [])
    assert "root_ca_data:/data/ca" in vols
    assert "certs_data:/shared_certs" in vols
    assert "certs_data" in compose_data.get("volumes", {})


def test_docker_compose_isolated_networks():
    """Проверяет изоляцию хранилищ, центра сертификации и выхода ядра к Vertex AI."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    networks = compose_data.get("networks", {})
    required_nets = {
        "pki_net",
        "edge_net",
        "admin_backend_net",
        "data_net",
        "agent_runtime_net",
        "runtime_pg_net",
        "vertex_net",
    }
    for net_name in required_nets:
        assert net_name in networks, f"Сеть {net_name} отсутствует в docker-compose.yml"

    # Проверка флагов internal: true
    assert networks["pki_net"].get("internal") is True, "pki_net должна быть строго изолирована (internal: true)"
    assert networks["data_net"].get("internal") is True, "data_net должна быть строго изолирована (internal: true)"
    assert networks["agent_runtime_net"]["internal"] is True

    # Проверка изоляции Root CA и сети agent_runtime_net
    services = compose_data["services"]
    runtime_net_services = []
    for svc_name, svc_conf in services.items():
        svc_nets = svc_conf.get("networks", [])
        if isinstance(svc_nets, dict):
            svc_nets = list(svc_nets.keys())
        if svc_name == "root-ca":
            assert "pki_net" in svc_nets
        else:
            assert "pki_net" not in svc_nets, f"Сервис {svc_name} не должен иметь доступа к изолированной сети pki_net"
        if "agent_runtime_net" in svc_nets:
            runtime_net_services.append(svc_name)

    assert sorted(runtime_net_services) == ["agent-runtime", "caddy", "vertex-egress"]
    assert [k for k, v in services.items() if "vertex_net" in v.get("networks", [])] == ["vertex-egress"]
    gateway = services["vertex-egress"]
    assert set(gateway["networks"]) == {"vertex_net", "agent_runtime_net"}
    assert not gateway.get("ports") and not gateway.get("env_file")
    assert set(gateway["environment"]) == {"VERTEX_LOCATION"}
    assert gateway["volumes"] == ["./src/infra/vertex_egress/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro"]
    assert gateway["read_only"] and gateway["cap_drop"] == ["ALL"]
    assert not gateway.get("privileged")
    runtime = services["agent-runtime"]
    assert all(networks[net]["internal"] for net in runtime["networks"])
    assert runtime["depends_on"]["vertex-egress"]["condition"] == "service_healthy"
    assert set(runtime["extra_hosts"]) == {
        "oauth2.googleapis.com=10.90.40.20",
        "aiplatform.googleapis.com=10.90.40.20",
        "${VERTEX_LOCATION:-global}-aiplatform.googleapis.com=10.90.40.20",
    }


def test_docker_compose_caddy_and_volumes_configuration():
    """
    Проверяет конфигурацию Caddy шлюза и персистентных томов:
    - caddy зависит от admin-server и root-ca (холодный старт без гонок);
    - caddy является единственной точкой входа в edge_net и связывает backend, simulation и runtime;
    - Наличие персистентных томов и выделенных сертификатных томов.
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    caddy = services["caddy"]
    deps = caddy.get("depends_on", [])
    if isinstance(deps, dict):
        deps = list(deps.keys())
    assert "admin-server" in deps
    assert "root-ca" in deps

    caddy_nets = caddy.get("networks", [])
    if isinstance(caddy_nets, dict):
        caddy_nets = list(caddy_nets.keys())
    assert "edge_net" in caddy_nets
    assert "admin_backend_net" in caddy_nets
    assert "simulation_net" not in caddy_nets
    assert "agent_runtime_net" in caddy_nets
    assert "data_net" not in caddy_nets
    assert "pki_net" not in caddy_nets

    # Проверяем, что edge_net не имеет никаких других сервисов, кроме caddy
    for s_name, s_conf in services.items():
        s_nets = s_conf.get("networks", [])
        if isinstance(s_nets, dict):
            s_nets = list(s_nets.keys())
        if s_name == "caddy":
            assert "edge_net" in s_nets
        else:
            assert "edge_net" not in s_nets, f"Сервис {s_name} не должен быть в публичной edge_net"

    vols = compose_data.get("volumes", {})
    for vol in [
        "root_ca_data", "postgres_data", "redis_data", "chroma_data", "minio_data",
        "caddy_data", "caddy_config", "ca_public", "admin_certs",
        "caddy_internal_certs", "agent_runtime_certs", "agent_runtime_data",
    ]:
        assert vol in vols, f"Том {vol} должен быть объявлен в volumes"


def test_docker_compose_host_process_isolation_no_internal_ports():
    """
    Проверяет защиту от других процессов на хосте:
    Внутренние сервисы (postgres, redis, minio, chroma, admin-server, simulation-api)
    НЕ должны пробрасывать порты на хост (ports:).
    Единственный сервис с портами на хост — caddy (80, 443).
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    for s_name, s_conf in services.items():
        ports = s_conf.get("ports", [])
        if s_name == "caddy":
            assert len(ports) > 0, "Caddy должен иметь порты 80 и 443"
            assert "80:80" in ports
            assert "443:443" in ports
        else:
            assert len(ports) == 0, f"Уязвимость изоляции процессов: сервис {s_name} имеет проброшенные порты на хост: {ports}"


def test_docker_compose_root_ca_race_condition_protection():
    """
    Проверяет устранение гонок холодного старта:
    Все сервисы, использующие сертификаты PKI, должны дожидаться успешного завершения root-ca.
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    dependent_on_ca = [
        "postgres-db", "redis", "minio", "admin-server", "vector-worker",
        "caddy",
        "agent-runtime",
    ]
    for s_name in dependent_on_ca:
        assert s_name in services, f"Сервис {s_name} отсутствует"
        deps = services[s_name].get("depends_on", {})
        assert isinstance(deps, dict), f"Сервис {s_name} должен использовать словарь depends_on с condition"
        assert "root-ca" in deps, f"Сервис {s_name} должен зависеть от root-ca"
        assert deps["root-ca"].get("condition") == "service_completed_successfully", (
            f"Сервис {s_name} должен ожидать condition: service_completed_successfully для root-ca"
        )


def test_env_example_pki_and_mtls_variables():
    """Проверяет наличие параметров центрального Root CA, mTLS и 2FA в .env.example."""
    env_example_path = Path(__file__).resolve().parents[2] / ".env.example"
    assert env_example_path.exists()

    with open(env_example_path, "r", encoding="utf-8") as f:
        env_content = f.read()

    assert "ROOT_CA_PASSPHRASE=" in env_content
    assert "FORCE_REGENERATE=" in env_content
    assert "ADMIN_DOMAIN=" in env_content
    assert "ADMIN_LOCAL_DOMAIN=" in env_content
    assert "CADDY_CLIENT_AUTH_MODE=require_and_verify" in env_content
    assert "REQUIRE_MTLS=true" in env_content
    assert "REQUIRE_2FA=true" in env_content


def test_docker_compose_admin_client_key_isolation():
    """
    SEC-02: Проверяет, что закрытый ключ супер-администратора (admin_client.key)
    НЕ монтируется в прикладные сервисы платформы.
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    app_services = [
        "admin-server", "vector-worker", "caddy", "agent-runtime",
    ]
    for s_name in app_services:
        vols = services[s_name].get("volumes", [])
        for v in vols:
            assert "admin_client_certs" not in v, f"Сервис {s_name} не должен монтировать закрытый ключ администратора!"
            assert "certs_data:/certs:ro" not in v, f"Сервис {s_name} не должен монтировать общий неразделенный том certs_data!"
            if s_name != "caddy":
                assert "caddy_internal_certs" not in v
            if s_name != "agent-runtime":
                assert "agent_runtime_certs" not in v


def test_docker_compose_resource_limits_sec22():
    """
    SEC-22: Проверяет наличие лимитов ресурсов (mem_limit, cpus, pids_limit или deploy.resources.limits)
    для всех объявленных сервисов.
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    for s_name, s_conf in services.items():
        has_direct_limits = "mem_limit" in s_conf and "cpus" in s_conf
        has_deploy_limits = False
        deploy = s_conf.get("deploy", {})
        if isinstance(deploy, dict):
            limits = deploy.get("resources", {}).get("limits", {})
            if "memory" in limits and "cpus" in limits:
                has_deploy_limits = True

        assert has_direct_limits or has_deploy_limits, (
            f"Сервис {s_name} должен иметь настроенные лимиты ресурсов (mem_limit, cpus или deploy.resources.limits)!"
        )


def test_vector_worker_does_not_receive_proxy_secret():
    """Проверяет, что vector-worker не получает PROXY_INTERNAL_SECRET через env_file."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        services = yaml.safe_load(f)["services"]

    worker = services["vector-worker"]
    assert "env_file" not in worker
    worker_env = worker["environment"]
    assert not any("PROXY_INTERNAL_SECRET" in item for item in worker_env)
    for required in (
        "REDIS_PASSWORD=",
        "MINIO_ACCESS_KEY=",
        "MINIO_SECRET_KEY=",
        "DATA_ENCRYPTION_KEY=",
        "VERTEX_PROJECT=",
    ):
        assert any(required in item for item in worker_env), required

    admin_env = services["admin-server"]["environment"]
    assert any("PROXY_INTERNAL_SECRET" in item for item in admin_env)
    assert "env_file" not in services["admin-server"]


def test_caddy_mounts_platform_cert_on_docker_addresses():
    """Проверяет том сертификата платформы и внутренние адреса Caddy."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    caddy = compose_data["services"]["caddy"]
    assert "edge_certs:/etc/caddy/edge:ro" in caddy["volumes"]
    assert "caddy_internal_certs:/etc/caddy/internal:ro" in caddy["volumes"]
    assert not any("admin_certs" in item or "admin_server.key" in item for item in caddy["volumes"])
    assert "ALL" in caddy.get("cap_drop", [])
    assert "NET_BIND_SERVICE" in caddy.get("cap_add", [])
    assert "no-new-privileges:true" in caddy.get("security_opt", [])
    assert "443:443" in caddy["ports"]
    assert "80:80" in caddy["ports"]
    for volume in caddy["volumes"]:
        assert "admin_client" not in volume
        assert "bank.key" not in volume

    assert caddy["networks"]["edge_net"]["ipv4_address"] == "10.90.10.10"
    assert caddy["networks"]["admin_backend_net"]["ipv4_address"] == "10.90.20.10"
    assert caddy["networks"]["agent_runtime_net"]["ipv4_address"] == "10.90.40.10"
    edge_priority = caddy["networks"]["edge_net"]["gw_priority"]
    assert edge_priority > caddy["networks"]["admin_backend_net"]["gw_priority"]
    assert edge_priority > caddy["networks"]["agent_runtime_net"]["gw_priority"]

    networks = compose_data["networks"]
    assert networks["edge_net"]["ipam"]["config"][0]["gateway"] == "10.90.10.1"
    assert networks["admin_backend_net"]["ipam"]["config"][0]["gateway"] == "10.90.20.1"
    assert networks["agent_runtime_net"]["ipam"]["config"][0]["gateway"] == "10.90.40.1"


def test_agent_runtime_starts_without_simulation_dependencies() -> None:
    """Проверяет, что даже косвенные зависимости ядра не запускают учебные финансовые сервисы."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    services = yaml.safe_load(compose_path.read_text(encoding="utf-8"))["services"]
    pending = ["agent-runtime"]
    seen: set[str] = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        pending.extend(services[name].get("depends_on", ()))
    assert seen.isdisjoint({"simulation-api", "simulations-seeder", "bank-worker", "invest-worker", "digital-worker"})


def test_agent_runtime_service_isolation_environment_and_db_sentinel():
    """Проверяет изоляцию agent-runtime, полный набор переменных, образ MinIO и sentinel postgres-db."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    compose_data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = compose_data["services"]

    runtime = services["agent-runtime"]
    assert runtime["build"]["dockerfile"] == "src/agent_runtime/Dockerfile"
    assert runtime["user"] == "10001:10001"
    assert runtime["read_only"] is True
    assert "ALL" in runtime["cap_drop"]
    assert "no-new-privileges:true" in runtime["security_opt"]
    assert "/tmp:rw,noexec,nosuid,size=64m" in runtime["tmpfs"]
    assert runtime["networks"] == ["agent_runtime_net", "runtime_pg_net"]
    assert runtime["depends_on"]["postgres-db"]["condition"] == "service_healthy"
    assert "env_file" not in runtime
    assert runtime["volumes"] == [
        "agent_runtime_data:/legacy-state:ro",
        "agent_runtime_socket:/app/run",
        "agent_runtime_jobs_key:/app/jobs-key",
        "connector_api_socket:/app/connectors/api:ro",
        "connector_mcp_socket:/app/connectors/mcp:ro",
        "connector_browser_socket:/app/connectors/browser:ro",
        "agent_runtime_rag_certs:/app/certs:ro",
        "./data:/app/data:ro",
    ]
    assert "simulation-api" not in services
    assert runtime["depends_on"]["root-ca"]["condition"] == "service_completed_successfully"
    assert runtime["depends_on"]["caddy"]["condition"] == "service_healthy"
    assert runtime["depends_on"]["admin-server"]["condition"] == "service_healthy"
    assert "simulation-api" not in runtime["depends_on"]

    assert not runtime.get("ports")
    assert runtime["healthcheck"]["test"] == ["CMD", "python", "/app/src/agent_runtime/api/healthcheck.py"]
    assert (compose_path.parent / runtime["healthcheck"]["test"][-1].removeprefix("/app/")).is_file()
    assert runtime["stop_grace_period"] == "30s"
    runtime_env = runtime["environment"]
    for param in ("PROXY_INTERNAL_SECRET", "AGENT_RUNTIME_STATE_DB", "ADMIN_DB_PASSWORD", "VECTOR_DB_PASSWORD"):
        assert not any(param in item for item in runtime_env)
    expected_prefixes = (
        "AGENT_RUNTIME_CLIENT_ID=",
        "AGENT_RUNTIME_ISSUER_KEY=",
        "AGENT_RUNTIME_CONNECTOR_KEY=",
        "AGENT_RUNTIME_CONNECTOR_DIR=/app/connectors",
        "AGENT_RUNTIME_CONNECTOR_WRITES=${AGENT_RUNTIME_CONNECTOR_WRITES:-false}",
        "AGENT_RUNTIME_JOBS_KEY_FILE=/app/jobs-key/jobs.key",
        "AGENT_RUNTIME_PRIVACY_KEY_FILE=/app/jobs-key/privacy.key",
        "AGENT_RUNTIME_SOCKET=/app/run/runtime.sock",
        "AGENT_RUNTIME_DB_HOST=postgres-db",
        "AGENT_RUNTIME_DB_PORT=5432",
        "AGENT_RUNTIME_DB_NAME=runtime_db",
        "AGENT_RUNTIME_DB_USER=runtime_app",
        "AGENT_RUNTIME_DB_PASSWORD=${RUNTIME_DB_PASSWORD:?RUNTIME_DB_PASSWORD is required}",
        "AGENT_RUNTIME_DB_CA=/app/certs/ca.crt",
        "AGENT_RUNTIME_LEGACY_STATE=/legacy-state/agent_runtime.db",
        "AGENT_RUNTIME_RAG_URL=",
        "AGENT_RUNTIME_RAG_CA=",
        "AGENT_RUNTIME_RAG_CLIENT_CERT=",
        "AGENT_RUNTIME_RAG_CLIENT_KEY=",
        "AGENT_RUNTIME_RAG_SERVER_CERT=",
        "GOOGLE_APPLICATION_CREDENTIALS=/app/data/gcp-service-account.json",
        "VERTEX_PROJECT=",
        "VERTEX_LOCATION=",
        "MAIN_MODEL_NAME=",
    )
    for prefix in expected_prefixes:
        assert any(item.startswith(prefix) for item in runtime_env), prefix

    assert "AGENT_RUNTIME_RAG_PROVIDER=${AGENT_RUNTIME_RAG_PROVIDER:-}" in runtime_env
    assert not any(
        item.startswith(("AGENT_RUNTIME_BANK_", "AGENT_RUNTIME_INVEST_", "AGENT_RUNTIME_DIGITAL_"))
        for item in runtime_env
    )

    pg_test = " ".join(str(part) for part in services["postgres-db"]["healthcheck"]["test"])
    assert "/var/run/postgresql/.app_roles_ready" in pg_test
    assert "PGSSLMODE=verify-full" in pg_test and "psql -h" in pg_test.replace("-X ", "")

    assert services["minio"]["image"] == "${MINIO_IMAGE:-elestio/minio:latest}"


def test_vertex_services_use_adc_and_public_tls_roots():
    """Проверяет read-only ADC и отсутствие переопределения публичного TLS для Vertex AI."""
    root = Path(__file__).resolve().parents[2]
    compose_data = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose_data["services"]
    networks = compose_data["networks"]
    template_variables = {
        line.partition("=")[0]
        for line in (root / ".env.example").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    }

    blocked_variables = {"SSL_CERT_FILE", "VERTEX_BASE_URL", "GATEWAY_SECRET"}
    assert blocked_variables.isdisjoint(template_variables)
    for service_name in ("admin-server", "vector-worker", "agent-runtime"):
        service = services[service_name]
        environment = set(service["environment"])
        env_keys = {item.partition("=")[0] for item in environment}
        assert blocked_variables.isdisjoint(env_keys), service_name
        assert "GOOGLE_APPLICATION_CREDENTIALS=/app/data/gcp-service-account.json" in environment
        assert "./data:/app/data:ro" in service["volumes"], service_name
        if service_name == "agent-runtime":
            assert all(networks[network]["internal"] for network in service["networks"])
            assert not networks["vertex_net"].get("internal", False)
        else:
            assert any(not networks[network].get("internal", False) for network in service["networks"])

    vector_env = services["vector-worker"]["environment"]
    assert "EMBEDDING_MODEL_NAME=${EMBEDDING_MODEL_NAME:-vertex_ai/gemini-embedding-2}" in vector_env
    runtime_env = services["agent-runtime"]["environment"]
    assert "MAIN_MODEL_NAME=${MAIN_MODEL_NAME:-vertex_ai/gemini-4-neon}" in runtime_env


def test_docker_compose_passes_admin_domains_and_cors_origins():
    """Проверяет передачу настраиваемых доменов в PKI, Caddy и API."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    services = yaml.safe_load(compose_path.read_text(encoding="utf-8"))["services"]

    for name in ("root-ca", "admin-server", "caddy"):
        environment = services[name]["environment"]
        assert "ADMIN_DOMAIN=${ADMIN_DOMAIN:-admin.fin-ai-agent.ru}" in environment
        assert "ADMIN_LOCAL_DOMAIN=${ADMIN_LOCAL_DOMAIN:-admin.fin-ai-agent.local}" in environment
        if name == "admin-server":
            assert "CORS_ALLOWED_ORIGINS=${CORS_ALLOWED_ORIGINS:-}" in environment


def test_env_example_has_no_duplicate_keys() -> None:
    """Проверяет отсутствие дублирующихся ключей и каноническую модель эмбеддингов в .env.example."""
    env_example = Path(__file__).resolve().parents[2] / ".env.example"
    content = env_example.read_text(encoding="utf-8")
    seen: dict[str, list[int]] = {}
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key = stripped.split("=", 1)[0].strip()
        seen.setdefault(key, []).append(line_no)

    duplicates = {key: lines for key, lines in seen.items() if len(lines) > 1}
    assert not duplicates, f"Обнаружены дублирующиеся ключи в .env.example: {duplicates}"
    assert "EMBEDDING_MODEL_NAME=vertex_ai/gemini-embedding-2" in content.splitlines()
    assert "EMBEDDING_MODEL_NAME=gemini-embedding-2" not in content.splitlines()
    for stage3_key in (
        "AGENT_RUNTIME_RAG_PROVIDER",
        "ADMIN_DB_PASSWORD", "VECTOR_DB_PASSWORD", "AGENT_RUNTIME_CONNECTOR_KEY",
    ):
        assert stage3_key in seen, f"Отсутствует ключ Stage 3: {stage3_key}"


def test_docker_compose_env_files_optional_without_physical_dotenv() -> None:
    """Проверяет отсутствие env_file и наличие всех обязательных ссылок в .env.example."""
    root = Path(__file__).resolve().parents[2]
    compose_text = (root / "docker-compose.yml").read_text(encoding="utf-8")
    compose_data = yaml.safe_load(compose_text)
    services = compose_data["services"]

    assert not any("env_file" in service for service in services.values())

    env_keys = {
        line.split("=", 1)[0].strip()
        for line in (root / ".env.example").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#") and "=" in line
    }
    required_refs = set(re.findall(r"\$\{([A-Z0-9_]+)(?::\?[^}]*)?\}", compose_text))
    missing = sorted(required_refs - env_keys)
    assert not missing, f"Переменные без значений по умолчанию отсутствуют в .env.example: {missing}"


def _resolve_compose_command() -> list[str] | None:
    """Возвращает доступную и рабочую команду Docker Compose либо None."""
    for candidate in (["docker", "compose"], ["docker-compose"]):
        if not shutil.which(candidate[0]):
            continue
        probe = subprocess.run([*candidate, "version"], capture_output=True, text=True, check=False)
        if probe.returncode == 0:
            return candidate
    return None


def test_docker_compose_cli_validates_without_physical_dotenv(tmp_path: Path) -> None:
    """Проверяет валидацию docker-compose.yml через CLI с --env-file .env.example при отсутствии .env."""
    compose_cmd = _resolve_compose_command()
    if compose_cmd is None:
        pytest.skip("Docker Compose CLI недоступен в текущей тестовой среде")

    root = Path(__file__).resolve().parents[2]
    shutil.copy2(root / "docker-compose.yml", tmp_path / "docker-compose.yml")
    shutil.copy2(root / ".env.example", tmp_path / ".env.example")
    assert not (tmp_path / ".env").exists()

    result = subprocess.run(
        [*compose_cmd, "--env-file", ".env.example", "config", "--quiet"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
