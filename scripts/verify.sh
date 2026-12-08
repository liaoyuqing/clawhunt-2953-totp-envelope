#!/usr/bin/env bash
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PG_PORT="${POSTGRES_PORT:-5433}"
REDIS_PORT="${REDIS_PORT:-6379}"
export POSTGRES_PORT="$PG_PORT"
export REDIS_PORT="$REDIS_PORT"
export POSTGRES_USER=iam
export POSTGRES_DB=iam_totp_test
export POSTGRES_PASSWORD=iam
COMPOSE=(docker compose -f compose.yaml -f compose.test.yaml)
status=1

cleanup() {
    "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true
}
trap cleanup EXIT

"${COMPOSE[@]}" up -d postgres redis || exit 1

wait_healthy() {
    local name="$1"
    local deadline=$((SECONDS + 180))
    while (( SECONDS < deadline )); do
        if [ "$(docker inspect --format '{{.State.Health.Status}}' "$name" 2>/dev/null)" = "healthy" ]; then
            return 0
        fi
        sleep 2
    done
    echo "container $name did not become healthy within 3 minutes" >&2
    return 1
}

wait_healthy iam-totp-pg || exit 1
wait_healthy iam-totp-redis || exit 1

DB_USER=iam
DB_PASSWORD=iam
export TEST_DATABASE_URL="postgresql+psycopg://${DB_USER}:${DB_PASSWORD}@127.0.0.1:${PG_PORT}/iam_totp_test"
export TEST_REDIS_URL="redis://127.0.0.1:${REDIS_PORT}/5"
python -m pytest -q
status=$?
exit "$status"
