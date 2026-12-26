#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

revision=${1:-}
[[ "$revision" =~ ^[0-9a-f]{40}$ ]] || { printf 'Expected a full commit SHA.\n' >&2; exit 2; }
root=${ICLOUD_DEPLOY_ROOT:-/opt/icloud-mail}
state="$root/state"

# Reuse the production builder's lock, backups, and grouped health checks.
# A timer-triggered build may already hold the lock; verify its result below.
/usr/local/bin/icloud-mail-deploy --retry

deadline=$((SECONDS + 5400))
while [[ "$(cat "$state/deployed-commit" 2>/dev/null || true)" != "$revision" ]]; do
    if [[ "$(cat "$state/failed-commit" 2>/dev/null || true)" == "$revision" ]]; then
        printf 'Production deployment failed for %s.\n' "$revision" >&2
        journalctl -u icloud-mail-deploy.service -n 60 --no-pager || true
        exit 1
    fi
    if (( SECONDS >= deadline )); then
        printf 'Timed out waiting for production revision %s.\n' "$revision" >&2
        exit 1
    fi
    printf 'Waiting for production revision %s.\n' "$revision"
    sleep 15
done

actual=$(docker inspect icloud-api --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')
[[ "$actual" == "$revision" ]] || { printf 'Running API revision does not match deployment state.\n' >&2; exit 1; }
docker exec icloud-api wget -qO- http://127.0.0.1:8080/healthz
printf '\nVerified production revision %s.\n' "$revision"
