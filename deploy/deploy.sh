#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

root=${ICLOUD_DEPLOY_ROOT:-/opt/icloud-mail}
repo="$root/src"
state="$root/state"
mkdir -p "$state"
exec 8>"$state/deploy.lock"
flock -n 8 || exit 0

retry=false
case "${1:-}" in
    '') ;;
    --retry) retry=true ;;
    *) printf 'Usage: %s [--retry]\n' "$0" >&2; exit 2 ;;
esac

export GIT_TERMINAL_PROMPT=0 COMPOSE_PARALLEL_LIMIT=1
cd "$repo"
git fetch --depth=1 origin main
revision=$(git rev-parse refs/remotes/origin/main)
[[ "$revision" =~ ^[0-9a-f]{40}$ ]]
previous=$(cat "$state/deployed-commit" 2>/dev/null || true)
[[ -z "$previous" || "$previous" =~ ^[0-9a-f]{40}$ ]]
if [[ "$revision" == "$previous" && "$retry" == false ]]; then exit 0; fi
if [[ "$retry" == false && -f "$state/failed-commit" && "$(cat "$state/failed-commit")" == "$revision" ]]; then
    printf 'Commit %s previously failed; inspect journal and run with --retry.\n' "$revision" >&2
    exit 1
fi

failed() {
    local result=$?
    printf '%s\n' "$revision" > "$state/failed-commit"
    printf 'Deployment failed for %s (exit %s); successful revision remains %s.\n' "$revision" "$result" "${previous:-none}" >&2
    exit "$result"
}
trap failed ERR

# This is a dedicated, clean deployment checkout. Never discard local edits.
if [[ -n "$(git status --porcelain --untracked-files=normal)" ]]; then
    printf 'Deployment checkout has local changes; refusing to overwrite them.\n' >&2
    exit 1
fi
git checkout --detach "$revision"
export COMPOSE_FILE=compose.yaml:compose.sidecar.yaml:deploy/compose.production.yaml
export ICLOUD_DEPLOY_REVISION="$revision"
docker compose config -q

# Build native API/PostgreSQL images; only the x86-only sidecar uses emulation.
docker compose build --pull icloud-api postgres
# The native build can briefly raise load on a shared host. Let it settle before
# invoking the sidecar's resource guard instead of failing an otherwise ready update.
for attempt in {1..40}; do
    available_kib=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
    load_one=$(awk '{print $1}' /proc/loadavg)
    if (( available_kib >= ${SIDECAR_MIN_MEM_KIB:-2097152} )) && \
        awk -v cur="$load_one" -v lim="${SIDECAR_MAX_LOAD1:-8}" 'BEGIN {exit !(cur <= lim)}'; then
        break
    fi
    if (( attempt == 40 )); then
        printf 'Resources remained busy: MemAvailable=%s KiB, load1=%s.\n' "$available_kib" "$load_one" >&2
        exit 1
    fi
    printf 'Waiting for sidecar build resources: MemAvailable=%s KiB, load1=%s.\n' "$available_kib" "$load_one"
    sleep 15
done
DOCKER_DEFAULT_PLATFORM=linux/amd64 \
    bash scripts/stage-and-build-sidecar.sh --fetch --build --tag "icloud-mail-sidecar:$revision"

if [[ -n "$previous" ]]; then
    ICLOUD_DEPLOY_REVISION="$previous" ICLOUD_API_BACKUP_DIR="$root/backups" \
        bash scripts/backup-local.sh
fi

# Starting PostgreSQL creates the private project bridge. Trust just its gateway
# for the existing host reverse proxy, rather than an entire private IP range.
project=$(docker compose config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')
if ! docker network inspect "${project}_default" >/dev/null 2>&1; then
    docker network create --driver bridge \
        --label "com.docker.compose.project=$project" \
        --label com.docker.compose.network=default \
        --opt com.docker.network.driver.mtu=1410 "${project}_default"
fi
docker compose up -d --no-build --pull never --wait --wait-timeout 180 postgres
gateway=$(docker network inspect "${project}_default" --format '{{(index .IPAM.Config 0).Gateway}}')
python3 - "$repo/.env" "$gateway" <<'PY'
import ipaddress
import pathlib
import sys
env = pathlib.Path(sys.argv[1])
gateway = ipaddress.IPv4Address(sys.argv[2])
key = 'ICLOUD_API_TRUSTED_PROXIES='
lines = [line for line in env.read_text().splitlines() if not line.startswith(key)]
lines.append(f'{key}127.0.0.1,::1,{gateway}/32')
env.write_text('\n'.join(lines) + '\n')
env.chmod(0o600)
PY
docker compose up -d --no-build --pull never --wait --wait-timeout 300
docker compose exec -T icloud-api wget -qO- http://127.0.0.1:8080/healthz
printf '\n'
printf '%s\n' "$revision" > "$state/deployed-commit.new"
mv "$state/deployed-commit.new" "$state/deployed-commit"
rm -f "$state/failed-commit"
printf 'Deployed %s successfully.\n' "$revision"
