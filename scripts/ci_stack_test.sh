#!/usr/bin/env bash
# End-to-end check of the PRODUCTION stack on real PostgreSQL (what CI runs).
#
#   scripts/ci_stack_test.sh
#
# The unit tests use in-memory SQLite, which accepts SQL and types that PostgreSQL
# rejects. This script builds docker-compose.prod.yml with throwaway secrets, applies
# the Alembic migrations through the backend entrypoint, runs scripts/smoke_stack.py
# through Nginx, checks the ingest rate limit, and runs the retention job against
# backdated rows. It uses its own project name and volumes and removes them at the end.
#
# NOTE: the compose file fixes container names, so stop any other copy of this stack
# first (`docker compose -f docker-compose.prod.yml down`, without -v, keeps its data).
set -euo pipefail

cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-bfgci}"
export ENV_FILE=".env.ci"
export HTTP_PORT="${HTTP_PORT:-18080}"
export ARCHIVE_DIR="${ARCHIVE_DIR:-$PWD/ci-archive}"
COMPOSE=(docker compose -f docker-compose.prod.yml --env-file "$ENV_FILE")
BASE="http://127.0.0.1:$HTTP_PORT"
PY="${PYTHON:-python3}"

rand() { openssl rand -hex 16; }
DB_PASSWORD="$(rand)"; ADMIN_PASSWORD="$(rand)Aa1"; INGEST_TOKEN="$(rand)$(rand)"

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "---- backend log ----"; "${COMPOSE[@]}" logs --tail=60 backend 2>&1 || true
    echo "---- proxy log ----";   "${COMPOSE[@]}" logs --tail=30 proxy 2>&1 || true
  fi
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -f "$ENV_FILE"
  rm -rf "$ARCHIVE_DIR"
  exit "$status"
}
trap cleanup EXIT

umask 077
cat > "$ENV_FILE" <<EOF
POSTGRES_PASSWORD=$DB_PASSWORD
DATABASE_URL=postgresql+psycopg://bfg_user:$DB_PASSWORD@postgres:5432/bruteforceguard
APP_ENV=production
LOG_LEVEL=INFO
CORS_ALLOWED_ORIGINS=$BASE
AUTH_BOOTSTRAP_ADMIN_USERNAME=admin
AUTH_BOOTSTRAP_ADMIN_PASSWORD=$ADMIN_PASSWORD
INGEST_API_TOKENS=$INGEST_TOKEN
RETENTION_DAYS=7
ENV_FILE=$ENV_FILE
HTTP_PORT=$HTTP_PORT
EOF
umask 022
mkdir -p "$ARCHIVE_DIR"; chmod 777 "$ARCHIVE_DIR"   # container user is UID 10001

echo "== build and start"
"${COMPOSE[@]}" up -d --build --wait --wait-timeout 240

echo "== smoke test through Nginx"
"$PY" scripts/smoke_stack.py --base-url "$BASE" --password "$ADMIN_PASSWORD" --ingest-token "$INGEST_TOKEN"

echo "== ingest rate limit answers 429 for a flood from one address"
codes="$("$PY" - "$BASE" "$INGEST_TOKEN" <<'PY'
import json, sys, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
base, token = sys.argv[1], sys.argv[2]
body = json.dumps({"timestamp": "2026-12-10T10:00:00Z", "source": "ci", "source_ip": "198.51.100.9",
                   "username": "flood", "result": "failure", "service": "ssh"}).encode()

def send(_):
    req = urllib.request.Request(base + "/api/v1/events/", data=body, method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
    try:
        return urllib.request.urlopen(req).status
    except urllib.error.HTTPError as exc:
        return exc.code

# Concurrent, so the rate (not the latency of one request) is what is limited.
with ThreadPoolExecutor(max_workers=40) as pool:
    seen = set(pool.map(send, range(500)))
print(" ".join(map(str, sorted(seen))))
PY
)"
echo "status codes seen: $codes"
case " $codes " in *" 429 "*) ;; *) echo "FAIL: no 429 from the ingest limit"; exit 1;; esac

echo "== retention on real PostgreSQL (INET and JSONB columns)"
PSQL=("${COMPOSE[@]}" exec -T postgres psql -U bfg_user -d bruteforceguard -tA)
"${PSQL[@]}" -c "UPDATE auth_events SET created_at = now() - interval '10 days' WHERE username = 'flood'"
before="$("${PSQL[@]}" -c "SELECT count(*) FROM auth_events WHERE created_at < now() - interval '7 days'")"
[ "$before" -gt 0 ] || { echo "FAIL: no backdated rows to purge"; exit 1; }
"${COMPOSE[@]}" exec -T backend python -c \
  "from app.services.retention_service import run_once; r = run_once(); print('purged', r.events if r else 'FAILED'); raise SystemExit(0 if r else 1)"
after="$("${PSQL[@]}" -c "SELECT count(*) FROM auth_events WHERE created_at < now() - interval '7 days'")"
[ "$after" = "0" ] || { echo "FAIL: $after old rows remain"; exit 1; }
csv="$(ls "$ARCHIVE_DIR"/auth_events-*.csv 2>/dev/null | head -1)"
[ -n "$csv" ] || { echo "FAIL: no archive CSV written"; exit 1; }
lines="$(wc -l < "$csv")"
[ "$lines" -gt "$before" ] || { echo "FAIL: CSV has $lines lines for $before rows"; exit 1; }
grep -q "198.51.100.9" "$csv" || { echo "FAIL: archived rows missing the source address"; exit 1; }
audit="$("${PSQL[@]}" -c "SELECT count(*) FROM security_audit_logs WHERE action = 'retention.purge' AND result = 'success'")"
[ "$audit" -ge 1 ] || { echo "FAIL: no retention audit entry"; exit 1; }
echo "retention ok: $before rows archived to $(basename "$csv")"

echo "ALL STACK CHECKS PASSED"
