from pathlib import Path
import re
import shutil
import subprocess

import pytest
import yaml


def test_docker_compose_simulations_seeder_profile():
    """
    Проверяет, что сервис simulations-seeder изолирован профилем 'seed',
    чтобы не запускаться автоматически и не перезаписывать данные БД при каждом docker compose up.
    """
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
    assert compose_path.exists(), "docker-compose.yml не найден в корне проекта"

    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    assert "services" in compose_data
    services = compose_data["services"]

    # 1. Проверяем наличие simulations-seeder
    assert "simulations-seeder" in services
    seeder = services["simulations-seeder"]

    # 2. Проверяем наличие профиля 'seed'
    assert "profiles" in seeder, "simulations-seeder должен иметь секцию 'profiles'"
    assert "seed" in seeder["profiles"], "simulations-seeder должен иметь профиль 'seed'"

    # 3. Проверяем, что рабочие сервисы НЕ зависят от seeder
    worker_services = ["bank-worker", "invest-worker", "digital-worker", "simulation-api"]
    for s_name in worker_services:
        if s_name in services:
            deps = services[s_name].get("depends_on", [])
            if isinstance(deps, dict):
                deps = list(deps.keys())
            assert "simulations-seeder" not in deps, f"Сервис {s_name} не должен зависеть от simulations-seeder"


def test_docker_compose_zero_trust_in_transit_encryption():
    """
    Проверяет, что docker-compose.yml полностью сконфигурирован под Zero-Trust:
    1. postgres-db запускается с ssl=on и примонтированными сертификатами;
    2. redis запускается с --tls-port 6379, --port 0 и сертификатами;
    3. minio монтирует certs/minio в /root/.minio/certs;
    4. admin-server, vector-worker, simulation-api монтируют /certs и имеют включенный TLS.
    """
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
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
    redis_cmd = redis_svc.get("command", "")
    assert "--tls-port 6379" in redis_cmd
    assert "--tls-protocols TLSv1.3" in redis_cmd
    assert "--port 0" in redis_cmd
    assert "--tls-cert-file /certs/redis.crt" in redis_cmd
    assert any("redis_certs:/certs:ro" in v or "certs_data:/certs:ro" in v for v in redis_svc.get("volumes", []))

    # 3. MinIO
    minio_svc = services["minio"]
    assert any("minio_certs:/certs:ro" in v or "certs_data:/certs:ro" in v for v in minio_svc.get("volumes", []))
    assert "--certs-dir /certs/minio" in minio_svc.get("command", "")

    # 4. Клиентские сервисы с изолированными томами PKI (SEC-02)
    admin_vols = services["admin-server"].get("volumes", [])
    assert any("admin_certs:/certs:ro" in v for v in admin_vols), "admin-server должен монтировать admin_certs:/certs:ro"

    svc_vols = services["simulation-api"].get("volumes", [])
    assert any("bank_certs:/certs:ro" in v for v in svc_vols), "simulation-api должен монтировать bank_certs:/certs:ro"
    assert "CRL_PATH=/certs/ca.crl" in services["admin-server"].get("environment", [])
    assert "CRL_PATH=/certs/ca.crl" in services["simulation-api"].get("environment", [])

    for s_name in ["vector-worker", "invest-worker", "digital-worker", "bank-worker"]:
        svc_vols = services[s_name].get("volumes", [])
        assert any("ca_public:/certs:ro" in v for v in svc_vols), f"{s_name} должен монтировать ca_public:/certs:ro"


def test_docker_compose_root_ca_service_and_pki_network():
    """
    Проверяет сервис root-ca в docker-compose.yml:
    - Сборка на базе src/pki/Dockerfile.ca;
    - Изоляция в подсети pki_net;
    - Монтирование тома root_ca_data:/data/ca и certs_data:/shared_certs;
    - restart: 'no' (разовая инициализация при bootstrap).
    """
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    assert "root-ca" in services, "Сервис root-ca должен быть объявлен в docker-compose.yml"

    ca_svc = services["root-ca"]
    assert ca_svc.get("build", {}).get("dockerfile") == "src/pki/Dockerfile.ca"
    assert ca_svc.get("container_name") == "root-ca-service"
    assert ca_svc.get("restart") == "no"
    assert ca_svc.get("networks") == ["pki_net"]

    vols = ca_svc.get("volumes", [])
    assert "root_ca_data:/data/ca" in vols
    assert "certs_data:/shared_certs" in vols
    assert "certs_data" in compose_data.get("volumes", {})


def test_docker_compose_six_isolated_networks():
    """
    Проверяет сетевую топологию Defense-in-Depth / Zero-Trust (6 подсетей):
    - Наличие pki_net, edge_net, admin_backend_net, data_net, simulation_net, agent_runtime_net;
    - Строгая изоляция: pki_net и data_net имеют флаг internal: true;
    - Изоляция Root CA: ни один другой сервис не подключен к pki_net;
    - Сеть agent_runtime_net обеспечивает выход к Vertex AI и содержит только caddy и agent-runtime.
    """
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    networks = compose_data.get("networks", {})
    required_nets = {
        "pki_net",
        "edge_net",
        "admin_backend_net",
        "data_net",
        "simulation_net",
        "agent_runtime_net",
    }
    for net_name in required_nets:
        assert net_name in networks, f"Сеть {net_name} отсутствует в docker-compose.yml"

    # Проверка флагов internal: true
    assert networks["pki_net"].get("internal") is True, "pki_net должна быть строго изолирована (internal: true)"
    assert networks["data_net"].get("internal") is True, "data_net должна быть строго изолирована (internal: true)"
    assert networks["agent_runtime_net"].get("internal") is not True, (
        "agent_runtime_net не должна иметь internal: true (нужен доступ к внешним шлюзам)"
    )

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

    assert sorted(runtime_net_services) == ["agent-runtime", "caddy"]


def test_docker_compose_caddy_and_volumes_configuration():
    """
    Проверяет конфигурацию Caddy шлюза и персистентных томов:
    - caddy зависит от admin-server и root-ca (холодный старт без гонок);
    - caddy является единственной точкой входа в edge_net и связывает backend, simulation и runtime;
    - Наличие персистентных томов и выделенных сертификатных томов.
    """
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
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
    assert "simulation_net" in caddy_nets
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
        "caddy_data", "caddy_config", "ca_public", "admin_certs", "bank_certs",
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
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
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
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    dependent_on_ca = [
        "postgres-db", "redis", "minio", "admin-server", "vector-worker",
        "simulation-api", "bank-worker", "invest-worker", "digital-worker", "caddy",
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
    env_example_path = Path(__file__).parent.parent / ".env.example"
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
    Сервисы simulation-api, workers, seeder получают только ca.crt или свои сервисные сертификаты.
    """
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    app_services = [
        "simulation-api", "bank-worker", "invest-worker", "digital-worker",
        "simulations-seeder", "admin-server", "vector-worker", "caddy", "agent-runtime",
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
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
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
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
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
    assert "env_file" in services["admin-server"]

    simulation_env = services["simulation-api"]["environment"]
    assert any("PROXY_INTERNAL_SECRET" in item for item in simulation_env)
    assert "simulation_net" in services["redis"]["networks"]
    assert "simulation_net" in services["simulation-api"]["networks"]


def test_caddy_mounts_platform_cert_on_docker_addresses():
    """Проверяет том сертификата платформы и внутренние адреса Caddy."""
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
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
    assert caddy["networks"]["simulation_net"]["ipv4_address"] == "10.90.30.10"
    assert caddy["networks"]["agent_runtime_net"]["ipv4_address"] == "10.90.40.10"
    edge_priority = caddy["networks"]["edge_net"]["gw_priority"]
    assert edge_priority > caddy["networks"]["admin_backend_net"]["gw_priority"]
    assert edge_priority > caddy["networks"]["simulation_net"]["gw_priority"]
    assert edge_priority > caddy["networks"]["agent_runtime_net"]["gw_priority"]

    networks = compose_data["networks"]
    assert networks["edge_net"]["ipam"]["config"][0]["gateway"] == "10.90.10.1"
    assert networks["admin_backend_net"]["ipam"]["config"][0]["gateway"] == "10.90.20.1"
    assert networks["simulation_net"]["ipam"]["config"][0]["gateway"] == "10.90.30.1"
    assert networks["agent_runtime_net"]["ipam"]["config"][0]["gateway"] == "10.90.40.1"


def test_agent_runtime_starts_without_simulation_dependencies() -> None:
    """Проверяет, что даже косвенные зависимости ядра не запускают учебные финансовые сервисы."""
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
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
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
    compose_data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = compose_data["services"]

    runtime = services["agent-runtime"]
    assert runtime["build"]["dockerfile"] == "src/agent_runtime/Dockerfile"
    assert runtime["user"] == "10001:10001"
    assert runtime["read_only"] is True
    assert "ALL" in runtime["cap_drop"]
    assert "no-new-privileges:true" in runtime["security_opt"]
    assert "/tmp:rw,noexec,nosuid,size=64m" in runtime["tmpfs"]
    assert runtime["networks"] == ["agent_runtime_net"]
    assert "env_file" not in runtime
    assert runtime["volumes"] == [
        "agent_runtime_data:/app/var",
        "agent_runtime_socket:/app/run",
        "agent_runtime_jobs_key:/app/jobs-key",
        "connector_api_socket:/app/connectors/api:ro",
        "connector_mcp_socket:/app/connectors/mcp:ro",
        "connector_browser_socket:/app/connectors/browser:ro",
        "agent_runtime_certs:/app/certs:ro",
        "./data:/app/data:ro",
    ]
    assert "simulation-api" in services
    assert runtime["depends_on"]["root-ca"]["condition"] == "service_completed_successfully"
    assert runtime["depends_on"]["caddy"]["condition"] == "service_healthy"
    assert runtime["depends_on"]["admin-server"]["condition"] == "service_healthy"
    assert "simulation-api" not in runtime["depends_on"]

    assert not runtime.get("ports")
    assert runtime["healthcheck"]["test"] == ["CMD", "python", "/app/src/agent_runtime/probe.py"]
    assert runtime["stop_grace_period"] == "30s"
    runtime_env = runtime["environment"]
    assert not any("PROXY_INTERNAL_SECRET" in item for item in runtime_env)
    expected_prefixes = (
        "AGENT_RUNTIME_CLIENT_ID=",
        "AGENT_RUNTIME_ISSUER_KEY=",
        "AGENT_RUNTIME_CONNECTOR_KEY=",
        "AGENT_RUNTIME_CONNECTOR_DIR=/app/connectors",
        "AGENT_RUNTIME_CONNECTOR_WRITES=${AGENT_RUNTIME_CONNECTOR_WRITES:-false}",
        "AGENT_RUNTIME_JOBS_KEY_FILE=/app/jobs-key/jobs.key",
        "AGENT_RUNTIME_PRIVACY_KEY_FILE=/app/jobs-key/privacy.key",
        "AGENT_RUNTIME_SOCKET=/app/run/runtime.sock",
        "AGENT_RUNTIME_STATE_DB=",
        "AGENT_RUNTIME_RAG_URL=",
        "AGENT_RUNTIME_RAG_CA=",
        "AGENT_RUNTIME_RAG_CLIENT_CERT=",
        "AGENT_RUNTIME_RAG_CLIENT_KEY=",
        "AGENT_RUNTIME_RAG_SERVER_CERT=",
        "AGENT_RUNTIME_BANK_PROVIDER=",
        "AGENT_RUNTIME_BANK_URL=",
        "AGENT_RUNTIME_BANK_CA=",
        "AGENT_RUNTIME_BANK_CLIENT_CERT=",
        "AGENT_RUNTIME_BANK_CLIENT_KEY=",
        "AGENT_RUNTIME_BANK_SERVER_CERT=",
        "AGENT_RUNTIME_INVEST_PROVIDER=",
        "AGENT_RUNTIME_INVEST_URL=",
        "AGENT_RUNTIME_INVEST_CA=",
        "AGENT_RUNTIME_INVEST_CLIENT_CERT=",
        "AGENT_RUNTIME_INVEST_CLIENT_KEY=",
        "AGENT_RUNTIME_INVEST_SERVER_CERT=",
        "AGENT_RUNTIME_INVEST_PAPER_ENABLED=",
        "AGENT_RUNTIME_DIGITAL_PROVIDER=",
        "AGENT_RUNTIME_DIGITAL_URL=",
        "AGENT_RUNTIME_DIGITAL_CA=",
        "AGENT_RUNTIME_DIGITAL_CLIENT_CERT=",
        "AGENT_RUNTIME_DIGITAL_CLIENT_KEY=",
        "AGENT_RUNTIME_DIGITAL_SERVER_CERT=",
        "GOOGLE_APPLICATION_CREDENTIALS=/app/data/gcp-service-account.json",
        "VERTEX_PROJECT=",
        "VERTEX_LOCATION=",
        "MAIN_MODEL_NAME=",
    )
    for prefix in expected_prefixes:
        assert any(item.startswith(prefix) for item in runtime_env), prefix

    assert "AGENT_RUNTIME_RAG_PROVIDER=${AGENT_RUNTIME_RAG_PROVIDER:-}" in runtime_env
    for domain in ("BANK", "INVEST", "DIGITAL"):
        for suffix in ("PROVIDER", "READ_ONLY", "URL", "CA", "CLIENT_CERT", "CLIENT_KEY", "SERVER_CERT"):
            var_name = f"AGENT_RUNTIME_{domain}_{suffix}"
            expected_entry = f"{var_name}=${{{var_name}:-}}"
            assert expected_entry in runtime_env, expected_entry
    assert "AGENT_RUNTIME_INVEST_PAPER_ENABLED=${AGENT_RUNTIME_INVEST_PAPER_ENABLED:-}" in runtime_env

    sim_env_items = [
        item for item in runtime_env
        if item.startswith(("AGENT_RUNTIME_BANK_", "AGENT_RUNTIME_INVEST_", "AGENT_RUNTIME_DIGITAL_"))
    ]
    assert sim_env_items
    for item in sim_env_items:
        assert "simulation-api.internal" not in item
        assert "runtime_sim" not in item
        assert "/app/certs/" not in item

    pg_test = " ".join(str(part) for part in services["postgres-db"]["healthcheck"]["test"])
    assert "/var/run/postgresql/.app_roles_ready" in pg_test
    assert "pg_isready" in pg_test

    assert services["minio"]["image"] == "${MINIO_IMAGE:-elestio/minio:latest}"


def test_vertex_services_use_adc_and_public_tls_roots():
    """Проверяет read-only ADC и отсутствие переопределения публичного TLS для Vertex AI."""
    root = Path(__file__).parent.parent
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
        assert any(not networks[network].get("internal", False) for network in service["networks"])

    vector_env = services["vector-worker"]["environment"]
    assert "EMBEDDING_MODEL_NAME=${EMBEDDING_MODEL_NAME:-vertex_ai/gemini-embedding-2}" in vector_env
    runtime_env = services["agent-runtime"]["environment"]
    assert "MAIN_MODEL_NAME=${MAIN_MODEL_NAME:-vertex_ai/gemini-4-neon}" in runtime_env


def test_docker_compose_passes_admin_domains_and_cors_origins():
    """Проверяет передачу настраиваемых доменов в PKI, Caddy и оба API."""
    compose_path = Path(__file__).parent.parent / "docker-compose.yml"
    services = yaml.safe_load(compose_path.read_text(encoding="utf-8"))["services"]

    for name in ("root-ca", "admin-server", "simulation-api", "caddy"):
        environment = services[name]["environment"]
        assert "ADMIN_DOMAIN=${ADMIN_DOMAIN:-admin.fin-ai-agent.ru}" in environment
        assert "ADMIN_LOCAL_DOMAIN=${ADMIN_LOCAL_DOMAIN:-admin.fin-ai-agent.local}" in environment
        if name in {"admin-server", "simulation-api"}:
            assert "CORS_ALLOWED_ORIGINS=${CORS_ALLOWED_ORIGINS:-}" in environment


def test_env_example_has_no_duplicate_keys() -> None:
    """Проверяет отсутствие дублирующихся ключей и каноническую модель эмбеддингов в .env.example."""
    env_example = Path(__file__).parent.parent / ".env.example"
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
        "AGENT_RUNTIME_BANK_PROVIDER",
        "AGENT_RUNTIME_BANK_READ_ONLY",
        "AGENT_RUNTIME_INVEST_PROVIDER",
        "AGENT_RUNTIME_INVEST_READ_ONLY",
        "AGENT_RUNTIME_INVEST_PAPER_ENABLED",
        "AGENT_RUNTIME_DIGITAL_PROVIDER",
        "AGENT_RUNTIME_DIGITAL_READ_ONLY",
    ):
        assert stage3_key in seen, f"Отсутствует ключ Stage 3: {stage3_key}"


def test_docker_compose_env_files_optional_without_physical_dotenv() -> None:
    """Проверяет необязательность .env в env_file и наличие всех обязательных ссылок в .env.example."""
    root = Path(__file__).parent.parent
    compose_text = (root / "docker-compose.yml").read_text(encoding="utf-8")
    compose_data = yaml.safe_load(compose_text)
    services = compose_data["services"]

    admin_env_file = services["admin-server"]["env_file"]
    assert admin_env_file == [{"path": ".env", "required": False}]

    for svc_name, svc_conf in services.items():
        if "env_file" not in svc_conf:
            continue
        env_files = svc_conf["env_file"]
        assert isinstance(env_files, list), f"{svc_name}: env_file должен быть списком"
        for entry in env_files:
            assert isinstance(entry, dict), f"{svc_name}: запись env_file должна быть объектом с required: false"
            if entry.get("path") == ".env":
                assert entry.get("required") is False, f"{svc_name}: .env должен иметь required: false"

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

    root = Path(__file__).parent.parent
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
