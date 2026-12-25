from pathlib import Path
import json
import re
import shutil
import subprocess

import pytest
import yaml


def test_knowledge_driver_isolation() -> None:
    """Сверяет отдельные сети, сокеты и ключи двух драйверов знаний."""
    config = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
    services = config["services"]
    assert config["networks"]["connectors_net"]["internal"]
    assert services["connector-api"]["network_mode"] == "none"
    assert services["rag-connector"]["networks"] == ["connectors_net"]
    assert services["tavily-driver"]["networks"] == ["tavily_net"]
    for name, service in services.items():
        volumes = service.get("volumes", [])
        assert ("connectors_net" in service.get("networks", [])) == (name in {"caddy-rag", "rag-connector"})
        assert ("tavily_net" in service.get("networks", [])) == (name == "tavily-driver")
        assert ("TAVILY_API_KEY" in str(service.get("environment", []))) == (name == "tavily-driver")
        assert any(str(v).startswith("rag_driver_certs:") for v in volumes) == (name in {"root-ca", "rag-connector"})
        for provider, svc_name in (("rag", "rag-connector"), ("tavily", "tavily-driver")):
            mounted = any(str(v).startswith(f"{provider}_driver_socket:") for v in volumes)
            assert mounted == (name in {"connector-api", svc_name})


def test_document_worker_isolation() -> None:
    """Ограничивает воркер внутренней сетью, собственными ролями, памятью и временным диском."""
    root = Path(__file__).resolve().parents[2]
    services = yaml.safe_load((root / "docker-compose.yml").read_text("utf-8"))["services"]
    worker = services["document-worker"]
    assert worker["container_name"] == "document-worker"
    assert worker["networks"] == ["data_net"]
    assert worker["read_only"] and worker["cap_drop"] == ["ALL"]
    assert worker["user"] == "10001:10001" and "ports" not in worker
    assert all(volume.endswith(":ro") for volume in worker["volumes"])
    tmpfs = worker["tmpfs"][0]
    assert "size=1g" in tmpfs
    assert all(flag in tmpfs for flag in ("noexec", "nosuid", "nodev"))
    assert "healthcheck" in worker and "/tmp/registry" in " ".join(worker["healthcheck"]["test"])
    assert worker["mem_limit"] == worker["memswap_limit"] == "8704m"
    assert worker["cpus"] == 2.5
    env = dict(item.split("=", 1) for item in worker["environment"])
    assert env["PYTHONUNBUFFERED"] == "1"
    assert env["POSTGRES_USER"] == "document_app"
    assert env["MINIO_ACCESS_KEY"] == "document-worker"
    assert env["DOCUMENT_MIN_FREE_BYTES"] == "268435456"
    assert "DOCUMENT_MIN_MEMORY_BYTES" not in env
    assert "DOCUMENT_HOST_RESERVE_BYTES" not in env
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
        ("app-server", "admin_app", "ADMIN_DB_PASSWORD"),
        ("rag-api", "rag_api_app", "RAG_API_DB_PASSWORD"),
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
        if name == "vector-worker":
            assert not any(key.startswith("REDIS_") for key in env)
            assert "redis" not in services[name]["depends_on"]
        else:
            assert env["REDIS_SSL"] == "true"
        if name == "rag-api":
            assert not any(key.startswith("MINIO_") for key in env)
            assert "minio" not in services[name]["depends_on"]
            assert env["REDIS_PASSWORD"] == "${REDIS_RAG_PASSWORD:?REDIS_RAG_PASSWORD is required}"
        else:
            assert env["MINIO_SECURE"] == env["MINIO_SSE_ENABLED"] == "true"
    assert services["rag-api"]["depends_on"]["app-server"]["condition"] == "service_healthy"
    assert services["rag-api"]["depends_on"]["redis"]["condition"] == "service_healthy"
    assert services["rag-api"]["restart"] == "unless-stopped"
    assert services["vector-worker"]["depends_on"]["app-server"]["condition"] == "service_healthy"
    assert "agent_runtime_certs:/legacy-runtime:ro" in services["root-ca"]["volumes"]
    for name, service in services.items():
        if name != "root-ca":
            assert not any(v.startswith("agent_runtime_certs:") for v in service.get("volumes", []))
    assert "agent_runtime_rag_certs:/app/certs:ro" in services["agent-runtime"]["volumes"]


def test_rag_redis_acl() -> None:
    """Проверяет раздельные разрешения Redis для отзывов, nonce и отчёта ядра."""
    services = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))["services"]
    command = services["redis"]["command"][-1]
    acl = command.split("user rag_api_app ", 1)[1].split(r"\n", 1)[0]
    assert acl == (
        "reset on #%s -@all +ping (+exists ~revoked:cert:* ~revoked:agent:*) (+set ~admin:nonce:rag:*) "
        "(+setex ~rag:runtime-report) (+subscribe &security:revocations)"
    )
    assert {name for name, svc in services.items() if "REDIS_RAG_PASSWORD" in str(svc.get("environment"))} == {
        "redis", "rag-api",
    }


def test_docker_compose_zero_trust_in_transit_encryption():
    """
    Проверяет, что docker-compose.yml полностью сконфигурирован под Zero-Trust:
    1. postgres-db запускается с ssl=on и примонтированными сертификатами;
    2. redis запускается с --tls-port 6379, --port 0 и сертификатами;
    3. minio монтирует certs/minio в /root/.minio/certs;
    4. app-server, vector-worker монтируют /certs и имеют включенный TLS.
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
    assert "user vector_app reset on" not in redis_cmd
    assert "--requirepass" not in redis_cmd
    assert "--tls-cert-file /certs/redis.crt" in redis_cmd
    assert any("redis_certs:/certs:ro" in v or "certs_data:/certs:ro" in v for v in redis_svc.get("volumes", []))

    # 3. MinIO
    minio_svc = services["minio"]
    assert any("minio_certs:/certs:ro" in v or "certs_data:/certs:ro" in v for v in minio_svc.get("volumes", []))
    assert "--certs-dir /certs/minio" in minio_svc.get("command", "")

    # 4. Клиентские сервисы с изолированными томами PKI (SEC-02)
    admin_vols = services["app-server"].get("volumes", [])
    assert any("admin_certs:/certs:ro" in v for v in admin_vols), "app-server должен монтировать admin_certs:/certs:ro"

    assert "CRL_PATH=/certs/ca.crl" in services["app-server"].get("environment", [])

    assert "ca_public:/certs:ro" in services["vector-worker"]["volumes"]
    assert "rag_api_certs:/certs:ro" in services["rag-api"]["volumes"]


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
        "admin_net",
        "data_net",
        "agent_runtime_net",
        "connectors_net",
        "rag_api_net",
        "runtime_pg_net",
        "vertex_net",
    }
    for net_name in required_nets:
        assert net_name in networks, f"Сеть {net_name} отсутствует в docker-compose.yml"

    # Проверка флагов internal: true
    assert networks["pki_net"].get("internal") is True, "pki_net должна быть строго изолирована (internal: true)"
    assert networks["admin_net"].get("internal") is True, "admin_net должна быть строго изолирована (internal: true)"
    assert networks["data_net"].get("internal") is True, "data_net должна быть строго изолирована (internal: true)"
    assert networks["agent_runtime_net"]["internal"] is True
    assert networks["connectors_net"]["internal"] is True
    assert networks["rag_api_net"]["internal"] is True

    # Проверка изоляции Root CA и сети agent_runtime_net
    services = compose_data["services"]
    runtime_net_services = []
    rag_api_net_services = []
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
        if "rag_api_net" in svc_nets:
            rag_api_net_services.append(svc_name)

    assert sorted(runtime_net_services) == ["agent-runtime", "caddy-rag", "vertex-egress"]
    assert sorted(rag_api_net_services) == ["caddy-rag", "rag-api"]
    assert sorted(k for k, v in services.items() if "vertex_net" in v.get("networks", [])) == (
        ["app-server", "rag-api", "vector-worker", "vertex-egress"]
    )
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
    Проверяет конфигурацию шлюзов caddy-app и caddy-rag и персистентных томов:
    - caddy-app зависит от app-server и root-ca, подключён к edge_net и admin_net;
    - caddy-rag зависит от rag-api и root-ca, подключён к agent_runtime_net, connectors_net и rag_api_net;
    - Наличие персистентных томов и выделенных сертификатных томов.
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    assert "caddy" not in services

    caddy_app = services["caddy-app"]
    app_deps = list(caddy_app.get("depends_on", {}).keys())
    assert "app-server" in app_deps
    assert "root-ca" in app_deps

    caddy_app_nets = list(caddy_app.get("networks", {}).keys())
    assert set(caddy_app_nets) == {"edge_net", "admin_net"}

    caddy_rag = services["caddy-rag"]
    rag_deps = list(caddy_rag.get("depends_on", {}).keys())
    assert "rag-api" in rag_deps
    assert "root-ca" in rag_deps

    caddy_rag_nets = list(caddy_rag.get("networks", {}).keys())
    assert set(caddy_rag_nets) == {"agent_runtime_net", "connectors_net", "rag_api_net"}

    # Проверяем, что edge_net не имеет никаких других сервисов, кроме caddy-app
    for s_name, s_conf in services.items():
        s_nets = s_conf.get("networks", [])
        if isinstance(s_nets, dict):
            s_nets = list(s_nets.keys())
        if s_name == "caddy-app":
            assert "edge_net" in s_nets
        else:
            assert "edge_net" not in s_nets, f"Сервис {s_name} не должен быть в публичной edge_net"

    vols = compose_data.get("volumes", {})
    for vol in [
        "root_ca_data", "postgres_data", "redis_data", "chroma_data", "minio_data",
        "caddy_data", "caddy_config", "caddy_rag_data", "caddy_rag_config",
        "ca_public", "admin_certs", "caddy_internal_certs", "agent_runtime_certs", "agent_runtime_data",
    ]:
        assert vol in vols, f"Том {vol} должен быть объявлен в volumes"


def test_docker_compose_host_process_isolation_no_internal_ports():
    """
    Проверяет защиту от других процессов на хосте:
    Внутренние сервисы (postgres, redis, minio, chroma, app-server, rag-api, caddy-rag)
    НЕ должны пробрасывать порты на хост (ports:).
    Единственный сервис с портами на хост — caddy-app (80, 443).
    """
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    services = compose_data["services"]
    for s_name, s_conf in services.items():
        ports = s_conf.get("ports", [])
        if s_name == "caddy-app":
            assert len(ports) > 0, "caddy-app должен иметь порты 80 и 443"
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
        "postgres-db", "redis", "minio", "app-server", "rag-api", "vector-worker",
        "caddy-app", "caddy-rag", "rag-connector", "agent-runtime",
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
        "app-server", "rag-api", "vector-worker", "caddy-app", "caddy-rag", "agent-runtime",
    ]
    for s_name in app_services:
        vols = services[s_name].get("volumes", [])
        for v in vols:
            assert "admin_client_certs" not in v, f"Сервис {s_name} не должен монтировать закрытый ключ администратора!"
            assert "certs_data:/certs:ro" not in v, f"Сервис {s_name} не должен монтировать общий неразделенный том certs_data!"
            if s_name != "caddy-rag":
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
    for forbidden in ("PROXY_INTERNAL_SECRET", "PROXY_APP_SECRET", "PROXY_RAG_SECRET"):
        assert not any(forbidden in item for item in worker_env)
    for required in (
        "MINIO_ACCESS_KEY=",
        "MINIO_SECRET_KEY=",
        "DATA_ENCRYPTION_KEY=",
        "VERTEX_PROJECT=",
    ):
        assert any(required in item for item in worker_env), required

    for name, secret in (("app", "PROXY_APP_SECRET"), ("rag", "PROXY_RAG_SECRET")):
        for service in (f"caddy-{name}", "app-server" if name == "app" else "rag-api"):
            env = services[service]["environment"]
            assert {item.split("=")[0] for item in env if item.startswith("PROXY_")} == {secret}
    assert "rag_api_certs:/certs:ro" in services["rag-api"]["volumes"]
    admin_env = services["app-server"]["environment"]
    assert any("PROXY_APP_SECRET" in item for item in admin_env)
    assert "env_file" not in services["app-server"]

    rag_env = services["rag-api"]["environment"]
    assert any("PROXY_RAG_SECRET" in item for item in rag_env)
    assert "env_file" not in services["rag-api"]
    for forbidden in ("ADMIN_PASSWORD_HASH", "ADMIN_TOTP_SECRET", "JWT_PRIVATE_KEY", "ADMIN_DB_PASSWORD"):
        assert not any(forbidden in item for item in rag_env)


def test_caddy_mounts_platform_cert_on_docker_addresses():
    """Проверяет разделённые тома сертификатов и внутренние адреса caddy-app и caddy-rag."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    caddy_app = compose_data["services"]["caddy-app"]
    assert "./src/infra/caddy/Caddyfile.app:/etc/caddy/Caddyfile:ro" in caddy_app["volumes"]
    assert "edge_certs:/etc/caddy/edge:ro" in caddy_app["volumes"]
    assert not any("caddy_internal_certs" in item for item in caddy_app["volumes"])
    assert not any("admin_certs" in item or "admin_server.key" in item for item in caddy_app["volumes"])
    assert "ALL" in caddy_app.get("cap_drop", [])
    assert "NET_BIND_SERVICE" in caddy_app.get("cap_add", [])
    assert "no-new-privileges:true" in caddy_app.get("security_opt", [])
    assert "443:443" in caddy_app["ports"]
    assert "80:80" in caddy_app["ports"]
    for volume in caddy_app["volumes"]:
        assert "admin_client" not in volume
        assert "bank.key" not in volume

    assert caddy_app["networks"]["edge_net"]["ipv4_address"] == "10.90.10.10"
    assert caddy_app["networks"]["admin_net"]["ipv4_address"] == "10.90.20.10"
    assert caddy_app["networks"]["edge_net"]["gw_priority"] > caddy_app["networks"]["admin_net"]["gw_priority"]

    caddy_rag = compose_data["services"]["caddy-rag"]
    assert "./src/infra/caddy/Caddyfile.rag:/etc/caddy/Caddyfile:ro" in caddy_rag["volumes"]
    assert "caddy_internal_certs:/etc/caddy/internal:ro" in caddy_rag["volumes"]
    assert not any("edge_certs" in item or "admin_device_renewal" in item for item in caddy_rag["volumes"])
    assert not caddy_rag.get("ports")
    assert caddy_rag["networks"]["agent_runtime_net"]["ipv4_address"] == "10.90.40.10"
    assert caddy_rag["networks"]["connectors_net"]["ipv4_address"] == "10.90.60.10"
    assert caddy_rag["networks"]["rag_api_net"]["ipv4_address"] == "10.90.70.10"

    networks = compose_data["networks"]
    assert networks["edge_net"]["ipam"]["config"][0]["gateway"] == "10.90.10.1"
    assert networks["admin_net"]["ipam"]["config"][0]["gateway"] == "10.90.20.1"
    assert networks["agent_runtime_net"]["ipam"]["config"][0]["gateway"] == "10.90.40.1"
    assert networks["connectors_net"]["ipam"]["config"][0]["gateway"] == "10.90.60.1"
    assert networks["rag_api_net"]["ipam"]["config"][0]["gateway"] == "10.90.70.1"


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
    assert runtime["depends_on"]["caddy-rag"]["condition"] == "service_healthy"
    assert runtime["depends_on"]["rag-api"]["condition"] == "service_healthy"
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
    for service_name in ("rag-api", "vector-worker", "agent-runtime"):
        service = services[service_name]
        environment = set(service["environment"])
        env_keys = {item.partition("=")[0] for item in environment}
        assert blocked_variables.isdisjoint(env_keys), service_name
        assert "GOOGLE_APPLICATION_CREDENTIALS=/app/data/gcp-service-account.json" in environment
        assert "./data:/app/data:ro" in service["volumes"], service_name
        external = {name for name in service["networks"] if not networks[name].get("internal")}
        assert external == (set() if service_name == "agent-runtime" else {"vertex_net"})

    app_env_keys = {item.partition("=")[0] for item in services["app-server"]["environment"]}
    assert {
        "GOOGLE_APPLICATION_CREDENTIALS",
        "VERTEX_PROJECT",
        "VERTEX_LOCATION",
        "EMBEDDING_MODEL_NAME",
        "CHROMA_HOST",
        "CHROMA_PORT",
        "CHROMA_AUTH_TOKEN",
    }.isdisjoint(app_env_keys)
    assert "./data:/app/data:ro" not in services["app-server"]["volumes"]
    assert not networks["vertex_net"].get("internal", False)

    vector_env = services["vector-worker"]["environment"]
    assert "EMBEDDING_MODEL_NAME=${EMBEDDING_MODEL_NAME:-vertex_ai/gemini-embedding-2}" in vector_env
    runtime_env = services["agent-runtime"]["environment"]
    assert "MAIN_MODEL_NAME=${MAIN_MODEL_NAME:-vertex_ai/gemini-4-neon}" in runtime_env


def test_docker_compose_passes_admin_domains_and_cors_origins():
    """Проверяет передачу настраиваемых доменов в PKI, Caddy и API."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    services = yaml.safe_load(compose_path.read_text(encoding="utf-8"))["services"]

    for name in ("root-ca", "app-server", "caddy-app"):
        environment = services[name]["environment"]
        assert "ADMIN_DOMAIN=${ADMIN_DOMAIN:-admin.fin-ai-agent.ru}" in environment
        assert "ADMIN_LOCAL_DOMAIN=${ADMIN_LOCAL_DOMAIN:-admin.fin-ai-agent.local}" in environment
        if name == "app-server":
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
        "ADMIN_DB_PASSWORD", "VECTOR_DB_PASSWORD", "RAG_API_DB_PASSWORD",
        "PROXY_APP_SECRET", "PROXY_RAG_SECRET", "AGENT_RUNTIME_CONNECTOR_KEY",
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


def test_app_server_and_vector_worker_hardening_and_minio_least_privilege() -> None:
    """Проверяет hardening app-server и vector-worker, а также read-only права MinIO для vector-worker."""
    root = Path(__file__).resolve().parents[2]
    services = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))["services"]

    expected_limits = {
        "app-server": ("size=1024m", "2048m", "2048M"),
        "vector-worker": ("size=768m", "2048m", "2048M"),
    }
    for service_name, (tmp_size, mem_limit, deploy_mem) in expected_limits.items():
        service = services[service_name]
        assert service["user"] == "10001:10001"
        assert service["read_only"] is True
        assert service["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in service["security_opt"]
        assert service["mem_limit"] == mem_limit
        assert service["deploy"]["resources"]["limits"]["memory"] == deploy_mem
        tmpfs_entries = service["tmpfs"]
        tmp_mount = next((entry for entry in tmpfs_entries if entry.startswith("/tmp:")), None)
        assert tmp_mount is not None, f"{service_name} должен монтировать ограниченный tmpfs /tmp"
        assert all(flag in tmp_mount for flag in ("noexec", "nosuid", "nodev", tmp_size))

    vector = services["vector-worker"]
    assert any(entry.startswith("/run/vector-health:") for entry in vector["tmpfs"])
    assert vector["depends_on"]["document-storage-init"]["condition"] == "service_completed_successfully"
    vector_env = dict(item.split("=", 1) for item in vector["environment"])
    assert vector_env["PYTHONUNBUFFERED"] == "1"
    assert vector_env["MINIO_ACCESS_KEY"] == "vector-worker"
    assert vector_env["MINIO_SECRET_KEY"] == "${VECTOR_MINIO_PASSWORD:?VECTOR_MINIO_PASSWORD is required}"
    assert "${MINIO_SECRET_KEY}" not in vector_env["MINIO_SECRET_KEY"]

    storage_init = services["document-storage-init"]
    assert "./src/infra/storage/minio/vector-policy.json:/vector-policy.json:ro" in storage_init["volumes"]
    init_env = dict(item.split("=", 1) for item in storage_init["environment"])
    assert init_env["VECTOR_MINIO_PASSWORD"] == "${VECTOR_MINIO_PASSWORD:?VECTOR_MINIO_PASSWORD is required}"

    policy = json.loads((root / "src/infra/storage/minio/vector-policy.json").read_text(encoding="utf-8"))
    statements = policy["Statement"]
    bucket_stmt = next(s for s in statements if s["Resource"] == ["arn:aws:s3:::document-registry"])
    object_stmt = next(s for s in statements if s["Resource"] == ["arn:aws:s3:::document-registry/*"])
    assert set(bucket_stmt["Action"]) == {"s3:GetBucketLocation", "s3:ListBucket"}
    assert object_stmt["Action"] == ["s3:GetObject"]

    setup_bytes = (root / "src/infra/storage/minio/document-user.sh").read_bytes()
    assert b"\r\n" not in setup_bytes, "Shell-скрипт document-user.sh должен использовать окончания строк LF"
    setup_text = setup_bytes.decode("utf-8")
    assert 'test "$DOCUMENT_MINIO_PASSWORD" != "$VECTOR_MINIO_PASSWORD"' in setup_text
    assert "mc admin policy create storage vector-worker /vector-policy.json" in setup_text
    assert "mc admin user add storage vector-worker" in setup_text
    assert "mc admin policy attach storage vector-worker --user vector-worker" in setup_text
