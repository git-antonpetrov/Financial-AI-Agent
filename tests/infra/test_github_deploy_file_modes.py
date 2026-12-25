"""Проверяет восстановление режимов отслеживаемых файлов обработчиком GitHub-выпуска."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HANDLER = ROOT / "scripts" / "deploy" / "deploy_github.sh"


def _handler_text() -> str:
    """Читает установленный обработчик выпуска из дерева репозитория."""
    return HANDLER.read_text(encoding="utf-8")


def _extract_restore_helpers(script: str) -> str:
    """Вырезает функции восстановления режимов, чтобы прогнать их вне полного выпуска."""
    start = script.index("is_protected_release_path() {")
    restore_at = script.index("restore_tracked_file_modes() {", start)
    end = script.index("\n}\n", restore_at)
    return script[start : end + 2]


def _mode(path: Path) -> int:
    """Возвращает POSIX-режим без типа файла."""
    return stat.S_IMODE(path.stat().st_mode)


def test_github_handler_restores_tracked_modes_after_merge_and_rollback() -> None:
    """Проверяет umask, источник режимов из индекса и точки вызова восстановления."""
    content = _handler_text()
    rollback = content.split("rollback() {", 1)[1].split("\n}\n", 1)[0]

    assert content.startswith("#!/usr/bin/env bash\n")
    assert "set -Eeuo pipefail" in content
    assert "umask 077" in content
    assert "git_site ls-files -s -z" in content
    assert "chmod -R" not in content
    assert "100644" in content
    assert "100755" in content
    assert "chmod 0644" in content
    assert "chmod 0755" in content
    assert "chmod a+rX" in content
    restore_body = content.split("restore_tracked_file_modes() {", 1)[1].split("\n}\n", 1)[0]
    assert "100644" in restore_body
    assert "100755" in restore_body
    assert "continue" in restore_body
    assert 'chmod 600 -- "$project/.env"' in content
    assert ".secrets" in content
    assert ".monitoring" in content
    assert ".venv" in content
    assert 'source "$project/' not in content
    assert "scripts/deploy/" not in restore_body

    merge_at = content.index('git_site merge --ff-only "$revision"')
    restore_after_merge = content.index("restore_tracked_file_modes", merge_at)
    deploy_at = content.index("scripts/deploy/deploy_prod.py")
    monitoring_at = content.index('systemctl start "financial-monitoring@')
    assert merge_at < restore_after_merge < deploy_at < monitoring_at

    reset_at = rollback.index('git_site reset --keep "$old"')
    env_restore_at = rollback.index('"$stage/env.before"')
    restore_at = rollback.index("restore_tracked_file_modes")
    compose_at = rollback.index('"${live[@]}" up -d --no-build --pull never')
    assert reset_at < env_restore_at < restore_at < compose_at
    assert "restore_tracked_file_modes || true" in rollback


def _init_repo(repo: Path) -> None:
    """Создаёт временный git-репозиторий с учебной конфигурацией автора."""
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "deploy-test@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Deploy Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "core.filemode", "true"], cwd=repo, check=True)
    subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=repo, check=True)


def _git(repo: Path, *args: str) -> None:
    """Выполняет git во временном репозитории без пользовательских хуков."""
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _write_restore_runner(path: Path, helpers: str) -> None:
    """Собирает изолированный запуск восстановления с тем же umask, что у обработчика."""
    path.write_text(
        "\n".join(
            [
                "#!/usr/bin/env bash",
                "set -Eeuo pipefail",
                "umask 077",
                'project=$1',
                'stage=$2',
                'git_site() { git -C "$project" "$@"; }',
                helpers,
                "restore_tracked_file_modes",
                "",
            ]
        ),
        encoding="utf-8",
        newline="\n",
    )


def _close_worktree(repo: Path) -> None:
    """Имитирует checkout при umask 077: файлы 0600, каталоги 0700."""
    protected = {".git", ".secrets", "data", ".monitoring", ".venv"}
    for current, dirnames, filenames in os.walk(repo):
        current_path = Path(current)
        relative = current_path.relative_to(repo)
        if relative.parts and relative.parts[0] in protected:
            dirnames[:] = []
            continue
        dirnames[:] = [name for name in dirnames if name not in protected]
        if current_path != repo:
            current_path.chmod(0o700)
        for name in filenames:
            if current_path == repo and name == ".env":
                continue
            target = current_path / name
            if target.is_symlink():
                continue
            target.chmod(0o600)


@pytest.mark.skipif(os.name != "posix", reason="Нужны POSIX-режимы и umask")
def test_restore_tracked_file_modes_after_umask_and_rollback(tmp_path: Path) -> None:
    """Проверяет 0644, 0755, закрытый .env и восстановление режимов после отката."""
    bash = os.environ.get("BASH") or "bash"
    repo = tmp_path / "repo"
    stage = tmp_path / "stage"
    repo.mkdir()
    stage.mkdir()
    _init_repo(repo)

    tracked = repo / "src" / "infra" / "storage" / "minio" / "document-user.sh"
    executable = repo / "scripts" / "monitoring" / "collect_metrics.py"
    spaced = repo / "src" / "file with space.txt"
    tracked.parent.mkdir(parents=True)
    executable.parent.mkdir(parents=True)
    tracked.write_text("#!/bin/sh\n", encoding="utf-8")
    executable.write_text("print('metrics')\n", encoding="utf-8")
    executable.chmod(0o755)
    spaced.write_text("space\n", encoding="utf-8")
    (repo / "README").write_text("v1\n", encoding="utf-8")
    _git(repo, "add", "src", "scripts", "README")
    _git(repo, "update-index", "--chmod=+x", "scripts/monitoring/collect_metrics.py")
    _git(repo, "commit", "-m", "base")
    listed = subprocess.check_output(
        ["git", "-C", str(repo), "ls-files", "-s", "scripts/monitoring/collect_metrics.py"],
        text=True,
    )
    assert listed.startswith("100755 "), listed
    first = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

    (repo / "README").write_text("v2\n", encoding="utf-8")
    _git(repo, "commit", "-am", "next")
    listed = subprocess.check_output(
        ["git", "-C", str(repo), "ls-files", "-s", "scripts/monitoring/collect_metrics.py"],
        text=True,
    )
    assert listed.startswith("100755 "), listed

    env_file = repo / ".env"
    secret = repo / ".secrets" / "token"
    data_key = repo / "data" / "gcp-service-account.json"
    monitoring = repo / ".monitoring" / "snapshot.json"
    untracked = repo / "notes.txt"
    secret.parent.mkdir()
    data_key.parent.mkdir()
    monitoring.parent.mkdir()
    env_file.write_text("TOKEN=fixture\n", encoding="utf-8")
    secret.write_text("fixture\n", encoding="utf-8")
    data_key.write_text("{}\n", encoding="utf-8")
    monitoring.write_text("{}\n", encoding="utf-8")
    untracked.write_text("keep\n", encoding="utf-8")
    env_file.chmod(0o600)
    secret.chmod(0o600)
    data_key.chmod(0o400)
    monitoring.chmod(0o600)
    untracked.chmod(0o600)
    secret.parent.chmod(0o700)
    data_key.parent.chmod(0o755)
    monitoring.parent.chmod(0o750)

    runner = tmp_path / "restore.sh"
    _write_restore_runner(runner, _extract_restore_helpers(_handler_text()))
    _close_worktree(repo)
    env_file.chmod(0o640)
    subprocess.run([bash, str(runner), str(repo), str(stage)], check=True)

    assert _mode(tracked) == 0o644
    assert _mode(executable) == 0o755
    assert _mode(spaced) == 0o644
    assert _mode(repo / "README") == 0o644
    assert _mode(tracked.parent) & 0o055 == 0o055
    assert _mode(executable.parent) & 0o055 == 0o055
    assert _mode(env_file) == 0o600
    assert _mode(secret) == 0o600
    assert _mode(secret.parent) == 0o700
    assert _mode(data_key) == 0o400
    assert _mode(data_key.parent) == 0o755
    assert _mode(monitoring) == 0o600
    assert _mode(untracked) == 0o600

    _git(repo, "reset", "--keep", first)
    _close_worktree(repo)
    env_file.chmod(0o600)
    subprocess.run([bash, str(runner), str(repo), str(stage)], check=True)

    assert (repo / "README").read_text(encoding="utf-8") == "v1\n"
    assert _mode(tracked) == 0o644
    assert _mode(executable) == 0o755
    assert _mode(spaced) == 0o644
    assert _mode(env_file) == 0o600
    assert _mode(secret) == 0o600
    assert _mode(data_key) == 0o400
