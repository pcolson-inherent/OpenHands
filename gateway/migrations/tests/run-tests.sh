#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MIGRATIONS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
POSTGRES_IMAGE="${POSTGRES_IMAGE:-postgres:18-alpine}"
UP_SQL="${MIGRATIONS_DIR}/sql/0001_identity_tenancy.up.sql"
DOWN_SQL="${MIGRATIONS_DIR}/sql/0001_identity_tenancy.down.sql"

if [[ ! -f "${UP_SQL}" || ! -f "${DOWN_SQL}" ]]; then
  echo "Missing migration SQL files in ${MIGRATIONS_DIR}/sql" >&2
  exit 1
fi

CONTAINER_NAME="gateway-migrations-test-$$-${RANDOM}"
CONTAINER_ID="$(docker run --rm -d \
  --name "${CONTAINER_NAME}" \
  -e POSTGRES_PASSWORD=gateway_test \
  -e POSTGRES_DB=gateway_test \
  -v "${MIGRATIONS_DIR}:/migrations:ro" \
  "${POSTGRES_IMAGE}")"

cleanup() {
  docker rm -f "${CONTAINER_ID}" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

# The official entrypoint starts a socket-only temporary server during init,
# then stops it and starts the final server listening on TCP. Wait on TCP so
# the migration never races the temporary init server shutdown.
ready=0
for _ in $(seq 1 120); do
  if docker exec "${CONTAINER_ID}" \
    pg_isready -h 127.0.0.1 -p 5432 -U postgres -d gateway_test >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.5
done
if [[ "${ready}" -ne 1 ]]; then
  echo "Temporary PostgreSQL did not become ready" >&2
  docker logs "${CONTAINER_ID}" >&2 || true
  exit 1
fi

run_psql_file() {
  local sql_file="$1"
  docker exec -i "${CONTAINER_ID}" \
    psql -X -v ON_ERROR_STOP=1 -U postgres -d gateway_test -f "${sql_file}"
}

echo "== Applying migration on an empty database =="
run_psql_file /migrations/sql/0001_identity_tenancy.up.sql

echo "== Running identity and tenancy behavior tests =="
run_psql_file /migrations/tests/test_0001_identity_tenancy.sql

echo "== Running concurrent owner removal tests =="
"${SCRIPT_DIR}/test_0001_owner_concurrency.sh" "${CONTAINER_ID}"

echo "== Rolling back migration =="
run_psql_file /migrations/sql/0001_identity_tenancy.down.sql

echo "== Verifying rollback removed every migration object =="
run_psql_file /migrations/tests/test_0001_rollback.sql

echo "== Re-applying migration after rollback =="
run_psql_file /migrations/sql/0001_identity_tenancy.up.sql
run_psql_file /migrations/tests/test_0001_reapply.sql

echo "PASS: migration, invariants, rollback and reapply succeeded on isolated temporary PostgreSQL"
