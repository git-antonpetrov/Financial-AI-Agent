#!/usr/bin/env bash
# Принимает от ограниченного SSH-ключа только проверенный коммит main.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin GIT_TERMINAL_PROMPT=0

revision=${SSH_ORIGINAL_COMMAND:-}
if [[ "$revision" == "probe" ]]; then
    printf '%s\n' 'VPS deploy key is restricted'
    exit 0
fi
if [[ ! "$revision" =~ ^[a-f0-9]{40}$ ]]; then
    echo 'Ожидается полный SHA коммита main.' >&2
    exit 64
fi

repository=git-antonpetrov/Financial-AI-Agent
project=$(realpath /opt/financial-ai-agent)
cd "$project"
owner=$(stat -c '%U' "$project")
[[ "$owner" != root && "$owner" != UNKNOWN ]]
git_site() { runuser -u "$owner" -- git -C "$project" "$@"; }

# Возвращает успех для секретов и служебных путей, которые выпуск не открывает.
is_protected_release_path() {
    local candidate=${1#./}
    case "$candidate" in
        .env|.secrets|.secrets/*|data|data/*|.monitoring|.monitoring/*|.venv|.venv/*|.git|.git/*)
            return 0
            ;;
    esac
    return 1
}

# umask 077 оставляет секреты и временные файлы выпуска закрытыми. Git на Linux
# создаёт рабочие файлы с учётом umask, поэтому после checkout режим 100644
# становится 600. Тогда контейнер не читает bind-mount, а служба мониторинга
# без CAP_DAC_OVERRIDE не открывает collect_metrics.py. Режимы возвращаются
# по индексу git, без обхода неотслеживаемых секретов.
restore_tracked_file_modes() {
    local listing record mode path target parent
    local -A directories=()

    listing=$(mktemp "$stage/tracked-modes.XXXXXXXX")
    git_site ls-files -s -z >"$listing"
    while IFS= read -r -d '' record || [[ -n "$record" ]]; do
        [[ -n "$record" ]] || continue
        mode=${record%% *}
        path=${record#*$'\t'}
        [[ "$path" != "$record" && -n "$path" ]] || continue
        case "$path" in
            /*|*../*|../*|*/..) continue ;;
        esac
        is_protected_release_path "$path" && continue
        target="$project/$path"
        case "$mode" in
            100644)
                if [[ -f "$target" && ! -L "$target" ]]; then
                    chmod 0644 -- "$target"
                fi
                ;;
            100755)
                if [[ -f "$target" && ! -L "$target" ]]; then
                    chmod 0755 -- "$target"
                fi
                ;;
            *)
                continue
                ;;
        esac
        parent=$(dirname -- "$path")
        while true; do
            if is_protected_release_path "$parent"; then
                break
            fi
            directories["$parent"]=1
            [[ "$parent" == "." ]] && break
            parent=$(dirname -- "$parent")
        done
    done <"$listing"
    rm -f -- "$listing"

    if ((${#directories[@]} > 0)); then
        for parent in "${!directories[@]}"; do
            if [[ "$parent" == "." ]]; then
                target="$project"
            else
                target="$project/$parent"
            fi
            if [[ -d "$target" && ! -L "$target" ]]; then
                chmod a+rX -- "$target"
            fi
        done
    fi

    if [[ -f "$project/.env" && ! -L "$project/.env" ]]; then
        chmod 600 -- "$project/.env"
    fi
}

test -x .venv/bin/python
test -f .env && test ! -L .env
test "$(git_site branch --show-current)" = main
test -z "$(git_site status --porcelain)"
volume=$(dirname "$project")
exec 7>"$volume/.release-deploy.lock"
flock -n 7

git_site -c credential.helper= fetch --no-tags "https://github.com/$repository.git" refs/heads/main:refs/remotes/origin/main
test "$(git_site rev-parse refs/remotes/origin/main)" = "$revision"
old=$(git_site rev-parse HEAD)
git_site merge-base --is-ancestor "$old" "$revision"

# Ключ не может обойти проверку CI даже при прямом вызове по SSH.
curl --fail --silent --show-error --retry 2 --max-time 12 \
    "https://api.github.com/repos/$repository/actions/workflows/ci.yml/runs?branch=main&event=push&head_sha=$revision&per_page=1" |
    python3 -c 'import json, sys
runs = json.load(sys.stdin)["workflow_runs"]
ok = bool(runs) and runs[0]["head_sha"] == sys.argv[1] and runs[0]["conclusion"] == "success"
if not ok:
    sys.exit("CI не подтверждён для запрошенного коммита")' "$revision"

# Копия .env и чистый контекст сборки остаются только на томе проекта.
mount_source=$(findmnt -n -o SOURCE --target "$project")
docker_root=$(docker info --format '{{.DockerRootDir}}')
test "$mount_source" = "$(findmnt -n -o SOURCE --target "$docker_root")"
mapper=$(basename "$mount_source")
[[ "$mount_source" == /dev/mapper/* && "$(cryptsetup status "$mapper")" == *"is active"* ]] || {
    echo 'Проект и Docker должны находиться на открытом LUKS-томе.' >&2
    exit 1
}
stage=$(mktemp -d "$volume/github-deploy.XXXXXXXX")
mkdir "$stage/source"
git_site archive "$revision" | tar -xf - -C "$stage/source"
cp --preserve=mode,ownership -- .env "$stage/env.before"
chmod 600 "$stage/env.before"

# Сборка идёт под временными тегами: рабочие контейнеры пока не меняются.
live=(docker compose)
name=$("${live[@]}" config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')
candidate=(docker compose --env-file "$project/.env" --project-directory "$stage/source" -p "$name"
    -f "$stage/source/docker-compose.yml")
"${candidate[@]}" config --format json | python3 -c 'import json, sys
from pathlib import Path
stage, revision = sys.argv[1:]
compose = json.load(sys.stdin)
rows, override = [], {}
for name, service in compose["services"].items():
    if "build" not in service:
        continue
    project_name = compose["name"]
    base = f"{project_name}-{name}"
    candidate = f"{base}:vps-{revision[:12]}"
    override[name] = {"image": candidate, "build": {"labels": {"org.opencontainers.image.revision": revision}}}
    rows.append((name, service.get("image", base), candidate, f"{base}:previous-vps-deploy"))
if not rows:
    sys.exit("Не найдены собираемые сервисы Compose")
Path(stage, "images.tsv").write_text("".join("\t".join(row) + "\n" for row in rows))
Path(stage, "release.json").write_text(json.dumps({"services": override}))' "$stage" "$revision"

services=()
while IFS=$'\t' read -r service target image backup; do
    services+=("$service")
    container=$("${live[@]}" ps --all --quiet "$service")
    test -n "$container"
    docker image tag "$(docker inspect --format '{{.Image}}' "$container")" "$backup"
done < "$stage/images.tsv"
"${candidate[@]}" -f "$stage/release.json" build "${services[@]}"

rollback() {
    local status=$?
    trap - ERR
    echo 'Не удалось завершить выпуск. Возвращаю предыдущую ревизию и образы.' >&2
    while IFS=$'\t' read -r service target image backup; do
        docker image tag "$backup" "$target" || true
    done < "$stage/images.tsv"
    if [[ "$(git_site rev-parse HEAD)" == "$revision" && "$old" != "$revision" ]]; then
        git_site reset --keep "$old" || true
    fi
    if ! cmp -s "$stage/env.before" .env; then cp --preserve=mode,ownership -- "$stage/env.before" .env; fi
    restore_tracked_file_modes || true
    "${live[@]}" up -d --no-build --pull never || true
    exit "$status"
}

test "$(git_site rev-parse HEAD)" = "$old"
test -z "$(git_site status --porcelain)"
trap rollback ERR
git_site merge --ff-only "$revision"
restore_tracked_file_modes
while IFS=$'\t' read -r service target image backup; do
    docker image tag "$image" "$target"
done < "$stage/images.tsv"
.venv/bin/python scripts/deploy/deploy_prod.py --skip-build --timeout 260

for service in "${services[@]}"; do
    container=$("${live[@]}" ps --all --quiet "$service")
    image=$(docker inspect --format '{{.Image}}' "$container")
    test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" = "$revision"
    printf 'Проверен образ %s: %s\n' "$service" "$revision"
done
systemctl start "financial-monitoring@${name}.service"
test "$(git_site rev-parse HEAD)" = "$revision"
test -z "$(git_site status --porcelain)"
if cmp -s "$stage/env.before" .env; then
    rm -- "$stage/env.before"
    echo 'Рабочий .env не изменился.'
fi
trap - ERR
printf 'VPS_DEPLOYED_SHA=%s\n' "$revision"
