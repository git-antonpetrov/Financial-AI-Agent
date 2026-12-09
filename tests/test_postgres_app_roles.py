"""Проверяет повторное применение ролей Postgres без живого кластера."""

import os
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "src" / "simulations" / "db" / "init_app_roles.sh"
WRAPPER = ROOT / "src" / "simulations" / "db" / "postgres-wrapper.sh"
ROLES = {
    "bank_app": "BANK_DB_PASSWORD",
    "invest_app": "INVEST_DB_PASSWORD",
    "digital_app": "DIGITAL_DB_PASSWORD",
}


def render(script: str, passwords: dict[str, str]) -> str:
    """Подставляет пароли ролей в текст скрипта.

    Аргументы:
        script: Исходный shell-скрипт.
        passwords: Пароль для каждой роли.

    Возвращает:
        Текст, в котором не осталось плейсхолдеров паролей.
    """
    rendered = script
    for role, env_name in ROLES.items():
        needle = "${" + env_name + "}"
        if needle not in rendered:
            raise AssertionError(f"В скрипте нет пароля {env_name}")
        rendered = rendered.replace(needle, passwords[role])
    return rendered


def apply_roles(sql: str, catalog: dict) -> None:
    """Применяет создание ролей и гранты к каталогу. Повтор обновляет пароль.

    Аргументы:
        sql: SQL скрипта после подстановки паролей.
        catalog: Состояние ролей, грантов и публичного доступа.

    Побочные эффекты:
        Меняет каталог. Повторный вызов не создаёт роль заново и не падает.
    """
    for role in ROLES:
        create = f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '"
        alter = f"ALTER ROLE {role} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '"
        if create not in sql or alter not in sql:
            raise AssertionError(f"Для {role} нет пары CREATE и ALTER")
        created_password = sql.split(create, 1)[1].split("'", 1)[0]
        altered_password = sql.split(alter, 1)[1].split("'", 1)[0]
        if created_password != altered_password:
            raise AssertionError(f"Пароли CREATE и ALTER для {role} различаются")
        guard = f"IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}')"
        if guard not in sql:
            raise AssertionError(f"Создание {role} не защищено проверкой существования")
        if role not in catalog["roles"]:
            catalog["roles"][role] = {"password": created_password, "superuser": False}
        else:
            catalog["roles"][role]["password"] = altered_password
            catalog["roles"][role]["superuser"] = False

    databases = (("bank_db", "bank_app"), ("invest_db", "invest_app"), ("digital_db", "digital_app"))
    for database_name, role in databases:
        grant = f"GRANT CONNECT ON DATABASE {database_name} TO {role};"
        revoke = f"REVOKE CONNECT ON DATABASE {database_name} FROM PUBLIC;"
        usage = f"GRANT USAGE, CREATE ON SCHEMA public TO {role};"
        defaults = (
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {role};"
        )
        for statement in (grant, revoke, usage, defaults):
            if statement not in sql:
                raise AssertionError(statement)
        catalog["connect"].add((database_name, role))
        catalog["public_connect"].discard(database_name)
        catalog["schema"].add(role)
        catalog["defaults"].add(role)


def test_initialized_volume_reapplies_roles_without_error():
    """Повтор скрипта обновляет пароль и оставляет те же гранты."""
    script = SCRIPT.read_text(encoding="utf-8")
    wrapper = WRAPPER.read_text(encoding="utf-8")
    assert "PG_VERSION" in wrapper
    assert "sh /docker-entrypoint-initdb.d/02-init_app_roles.sh" in wrapper
    assert "ADD COLUMN IF NOT EXISTS idempotency_key" in script
    assert "ix_auto_payments_idempotency_key" in script
    assert "table_name = 'auto_payments'" in script

    catalog = {
        "roles": {},
        "connect": set(),
        "public_connect": {"bank_db", "invest_db", "digital_db"},
        "schema": set(),
        "defaults": set(),
    }
    first_passwords = {role: f"first-{role}" for role in ROLES}
    apply_roles(render(script, first_passwords), catalog)
    assert catalog["roles"]["bank_app"]["password"] == "first-bank_app"
    assert catalog["public_connect"] == set()

    second_passwords = {role: f"second-{role}" for role in ROLES}
    apply_roles(render(script, second_passwords), catalog)
    assert catalog["roles"]["bank_app"]["password"] == "second-bank_app"
    assert catalog["roles"]["digital_app"]["password"] == "second-digital_app"
    assert catalog["roles"]["invest_app"]["superuser"] is False
    assert catalog["connect"] == {
        ("bank_db", "bank_app"),
        ("invest_db", "invest_app"),
        ("digital_db", "digital_app"),
    }
    assert catalog["schema"] == set(ROLES)
    assert catalog["defaults"] == set(ROLES)


def test_init_app_roles_transfers_ownership_and_covers_legacy_migrations():
    """Проверяет передачу владения таблиц/последовательностей и миграции для старых томов."""
    script = SCRIPT.read_text(encoding="utf-8")

    # В unquoted heredoc <<EOSQL каждый маркер $$ должен быть экранирован как \$\$.
    assert "\\$\\$" in script
    for line in script.splitlines():
        if "$$" in line and "\\$\\$" not in line:
            raise AssertionError(f"Неэкранированный $$ в heredoc: {line}")

    for role in ("bank_app", "invest_app", "digital_app"):
        assert f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO {role};" in script
        assert f"ALTER TABLE public.%I OWNER TO {role}" in script
        assert f"ALTER SEQUENCE public.%I OWNER TO {role}" in script

    assert "ORDER BY CASE WHEN c.relkind = 'S' THEN 1 ELSE 0 END" in script

    # Миграции bank_db
    for fragment in (
        "table_name = 'transactions'",
        "ADD COLUMN IF NOT EXISTS idempotency_key",
        "ix_transactions_idempotency_key",
        "ADD COLUMN IF NOT EXISTS first_payment_date DATE",
        "table_name = 'idempotency_records'",
        "ADD COLUMN IF NOT EXISTS operation_type",
        "ALTER COLUMN transaction_id DROP NOT NULL",
    ):
        assert fragment in script

    # Миграции invest_db
    for fragment in (
        "table_name = 'savings_accounts'",
        "table_name = 'deposits'",
        "table_name = 'broker_accounts'",
        "ADD COLUMN IF NOT EXISTS payout_account_id",
        "ADD COLUMN IF NOT EXISTS payout_nonce",
        "ADD COLUMN IF NOT EXISTS close_idempotency_key",
        "ADD COLUMN IF NOT EXISTS next_commission_date",
    ):
        assert fragment in script

    # Миграции digital_db
    for fragment in (
        "table_name = 'ruble_transactions'",
        "ADD COLUMN IF NOT EXISTS smart_contract_id",
        "table_name = 'smart_contracts'",
        "ADD COLUMN IF NOT EXISTS contract_spec",
        "ADD COLUMN IF NOT EXISTS allow_cancel BOOLEAN NOT NULL DEFAULT true",
        "ADD COLUMN IF NOT EXISTS cancel_idempotency_key",
    ):
        assert fragment in script


def _find_working_posix_sh() -> str | None:
    """Возвращает путь к работоспособному POSIX ``sh`` или ``None``, если оболочка недоступна в среде."""
    candidates = [shutil.which("sh")]
    git_sh = Path(r"C:\Program Files\Git\bin\sh.exe")
    if git_sh.is_file():
        candidates.append(str(git_sh))
    for candidate in candidates:
        if not candidate:
            continue
        try:
            probe = subprocess.run([candidate, "-c", "true"], capture_output=True, text=True, timeout=5)
        except OSError:
            continue
        if probe.returncode == 0:
            return candidate
    return None


def test_postgres_wrapper_and_init_app_roles_pgpassword_contract():
    """Проверяет LF-окончания, инициализацию PGPASSWORD и порядок unset в init_app_roles.sh."""
    wrapper_raw = WRAPPER.read_bytes()
    script_raw = SCRIPT.read_bytes()
    assert b"\r\n" not in wrapper_raw, "postgres-wrapper.sh должен использовать только LF"
    assert b"\r\n" not in script_raw, "init_app_roles.sh должен использовать только LF"

    wrapper = wrapper_raw.decode("utf-8")
    script = script_raw.decode("utf-8")

    assert 'if [ -s "${PGDATA}/PG_VERSION" ]; then' in wrapper
    assert 'docker-entrypoint.sh "$@" &' in wrapper
    assert "pg_isready -q" in wrapper
    assert "sh /docker-entrypoint-initdb.d/02-init_app_roles.sh" in wrapper

    set_eu_pos = script.index("set -eu")
    export_pos = script.index("export PGPASSWORD")
    first_psql_pos = script.index("psql -v ON_ERROR_STOP=1")
    last_psql_pos = script.rindex("psql -v ON_ERROR_STOP=1")
    unset_pos = script.index("unset PGPASSWORD")
    sentinel_pos = script.index("/var/run/postgresql/.app_roles_ready")

    assert set_eu_pos < export_pos < first_psql_pos <= last_psql_pos < unset_pos < sentinel_pos
    assert "${PGPASSWORD:-}" in script
    assert "${POSTGRES_PASSWORD_FILE:-}" in script
    assert "${POSTGRES_PASSWORD:-}" in script
    assert "PGPASSWORD:?" in script

    # Скрипт не должен выводить пароли в stdout или stderr.
    for line in script.splitlines():
        stripped = line.strip()
        if stripped.startswith(("echo ", "printf ")):
            for secret_var in (
                "PGPASSWORD",
                "POSTGRES_PASSWORD",
                "BANK_DB_PASSWORD",
                "INVEST_DB_PASSWORD",
                "DIGITAL_DB_PASSWORD",
            ):
                assert secret_var not in stripped, f"Возможная утечка {secret_var} в вывод: {stripped}"


def test_postgres_wrapper_runs_init_app_roles_with_pgpassword(tmp_path: Path):
    """Проверяет связку postgres-wrapper.sh и init_app_roles.sh при наличии PGDATA/PG_VERSION."""
    sh_bin = _find_working_posix_sh()
    if sh_bin is None:
        return

    pgdata = tmp_path / "pgdata"
    pgdata.mkdir()
    (pgdata / "PG_VERSION").write_text("15\n", encoding="utf-8")

    run_dir = tmp_path / "run_pg"
    run_dir.mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    missing_cert = tmp_path / "certs" / "postgres.key"
    psql_log = tmp_path / "psql_calls.log"
    sentinel_path = run_dir / ".app_roles_ready"

    init_copy = tmp_path / "init_app_roles.sh"
    init_text = SCRIPT.read_text(encoding="utf-8").replace("/var/run/postgresql", run_dir.as_posix())
    init_copy.write_bytes(init_text.encode("utf-8"))

    wrapper_copy = tmp_path / "postgres-wrapper.sh"
    wrapper_text = (
        WRAPPER.read_text(encoding="utf-8")
        .replace("/var/run/postgresql", run_dir.as_posix())
        .replace("/docker-entrypoint-initdb.d/02-init_app_roles.sh", init_copy.as_posix())
        .replace("/certs/postgres.key", missing_cert.as_posix())
    )
    wrapper_copy.write_bytes(wrapper_text.encode("utf-8"))

    entrypoint_stub = bin_dir / "docker-entrypoint.sh"
    entrypoint_stub.write_text(
        "#!/bin/sh\n"
        "attempt=0\n"
        f'while [ ! -f "{sentinel_path.as_posix()}" ] && [ "$attempt" -lt 40 ]; do\n'
        "    attempt=$((attempt + 1))\n"
        "    sleep 0.05\n"
        "done\n"
        "exit 0\n",
        encoding="utf-8",
    )
    entrypoint_stub.chmod(0o755)

    pg_isready_stub = bin_dir / "pg_isready"
    pg_isready_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    pg_isready_stub.chmod(0o755)

    psql_stub = bin_dir / "psql"
    psql_stub.write_text(
        "#!/bin/sh\n"
        "db=''\n"
        "while [ \"$#\" -gt 0 ]; do\n"
        "    case \"$1\" in\n"
        "        --dbname) db=\"$2\"; shift 2 ;;\n"
        "        *) shift ;;\n"
        "    esac\n"
        "done\n"
        f'printf "%s|%s|%s\\n" "$db" "${{POSTGRES_USER:-}}" "${{PGPASSWORD:-}}" >> "{psql_log.as_posix()}"\n'
        "cat >/dev/null\n",
        encoding="utf-8",
    )
    psql_stub.chmod(0o755)

    base_env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        "PGDATA": pgdata.as_posix(),
        "POSTGRES_USER": "finadmin",
        "BANK_DB_PASSWORD": "BankSecret_Test1!",
        "INVEST_DB_PASSWORD": "InvestSecret_Test1!",
        "DIGITAL_DB_PASSWORD": "DigitalSecret_Test1!",
    }
    secrets_to_protect = [
        "BankSecret_Test1!",
        "InvestSecret_Test1!",
        "DigitalSecret_Test1!",
        "PgEnvSecret_Test1!",
        "PgFileSecret_Test2!",
        "PgPresetSecret_Test3!",
    ]

    # 1. Рестарт существующего тома с POSTGRES_PASSWORD без заранее заданного PGPASSWORD.
    env_password = dict(base_env, POSTGRES_PASSWORD="PgEnvSecret_Test1!")
    res_env = subprocess.run(
        [sh_bin, wrapper_copy.as_posix(), "postgres"],
        env=env_password,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res_env.returncode == 0, res_env.stderr
    assert sentinel_path.is_file()
    lines_env = psql_log.read_text(encoding="utf-8").splitlines()
    assert lines_env == [
        "postgres|finadmin|PgEnvSecret_Test1!",
        "bank_db|finadmin|PgEnvSecret_Test1!",
        "invest_db|finadmin|PgEnvSecret_Test1!",
        "digital_db|finadmin|PgEnvSecret_Test1!",
    ]
    for secret in secrets_to_protect:
        assert secret not in res_env.stdout and secret not in res_env.stderr

    # 2. Рестарт существующего тома с POSTGRES_PASSWORD_FILE без POSTGRES_PASSWORD и PGPASSWORD.
    psql_log.unlink()
    sentinel_path.unlink()
    secret_file = tmp_path / "pg_password.txt"
    secret_file.write_text("PgFileSecret_Test2!\n", encoding="utf-8")
    env_file = dict(base_env, POSTGRES_PASSWORD_FILE=secret_file.as_posix())
    res_file = subprocess.run(
        [sh_bin, wrapper_copy.as_posix(), "postgres"],
        env=env_file,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res_file.returncode == 0, res_file.stderr
    assert sentinel_path.is_file()
    assert psql_log.read_text(encoding="utf-8").splitlines() == [
        "postgres|finadmin|PgFileSecret_Test2!",
        "bank_db|finadmin|PgFileSecret_Test2!",
        "invest_db|finadmin|PgFileSecret_Test2!",
        "digital_db|finadmin|PgFileSecret_Test2!",
    ]
    for secret in secrets_to_protect:
        assert secret not in res_file.stdout and secret not in res_file.stderr

    # 3. Холодный старт (source через docker-entrypoint.sh) с заданным PGPASSWORD и unset в конце.
    psql_log.unlink()
    sentinel_path.unlink()
    env_cold = dict(base_env, PGPASSWORD="PgPresetSecret_Test3!")
    res_cold = subprocess.run(
        [sh_bin, "-eu", "-c", '. "$1"; printf "POST_PG=%s\\n" "${PGPASSWORD-__UNSET__}"', "_", init_copy.as_posix()],
        env=env_cold,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res_cold.returncode == 0, res_cold.stderr
    assert re.search(r"^POST_PG=__UNSET__$", res_cold.stdout.strip())
    assert psql_log.read_text(encoding="utf-8").splitlines() == [
        "postgres|finadmin|PgPresetSecret_Test3!",
        "bank_db|finadmin|PgPresetSecret_Test3!",
        "invest_db|finadmin|PgPresetSecret_Test3!",
        "digital_db|finadmin|PgPresetSecret_Test3!",
    ]
    for secret in secrets_to_protect:
        assert secret not in res_cold.stdout and secret not in res_cold.stderr

    # 4. Отказ fail-closed при отсутствии PGPASSWORD, POSTGRES_PASSWORD и POSTGRES_PASSWORD_FILE.
    psql_log.unlink()
    sentinel_path.unlink()
    res_missing = subprocess.run(
        [sh_bin, wrapper_copy.as_posix(), "postgres"],
        env=base_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res_missing.returncode != 0
    assert not sentinel_path.exists()
    assert not psql_log.exists()
    for secret in secrets_to_protect:
        assert secret not in res_missing.stdout and secret not in res_missing.stderr
