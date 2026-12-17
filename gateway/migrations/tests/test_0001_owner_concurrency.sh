#!/usr/bin/env bash
set -euo pipefail

CONTAINER_ID="${1:?usage: $0 <postgres-container-id>}"
TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

BARRIER_PREFIX="/tmp/gateway-owner-concurrency-$$-${RANDOM}"

psql_exec() {
  docker exec -i "${CONTAINER_ID}" \
    psql -X -v ON_ERROR_STOP=1 -U postgres -d gateway_test "$@"
}

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Build a concurrent pair of psql sessions. Each session changes one owner
# membership inside an open transaction, writes its barrier file with COPY
# (which is visible to other server backends immediately), then waits up to
# five seconds for the peer barrier before committing. Both transactions have
# applied their change before either commit, deterministically exercising the
# deferred invariant under concurrency.
run_concurrent_pair() {
  local label="$1"
  local isolation="$2"
  local statement_one="$3"
  local statement_two="$4"

  local slot_one="${BARRIER_PREFIX}_${label}_1"
  local slot_two="${BARRIER_PREFIX}_${label}_2"
  local name_one
  local name_two
  name_one="${slot_one##*/}"
  name_two="${slot_two##*/}"

  # Session scripts differ only by the DELETE statement.
  cat > "${TMP_DIR}/${label}_1.sql" <<SQL
\set ON_ERROR_STOP on
BEGIN;
SET TRANSACTION ISOLATION LEVEL ${isolation};
${statement_one}
COPY (SELECT 1) TO '${slot_one}';
DO \$\$
DECLARE
  v_deadline timestamptz := clock_timestamp() + interval '5 seconds';
BEGIN
  LOOP
    IF EXISTS (
      SELECT 1
      FROM pg_ls_dir('/tmp') AS files(name)
      WHERE files.name = '${name_two}'
    ) THEN
      RETURN;
    END IF;
    IF clock_timestamp() > v_deadline THEN
      RAISE EXCEPTION 'barrier timeout waiting for peer';
    END IF;
    PERFORM pg_sleep(0.02);
  END LOOP;
END;
\$\$;
COMMIT;
SQL

  cat > "${TMP_DIR}/${label}_2.sql" <<SQL
\set ON_ERROR_STOP on
BEGIN;
SET TRANSACTION ISOLATION LEVEL ${isolation};
${statement_two}
COPY (SELECT 1) TO '${slot_two}';
DO \$\$
DECLARE
  v_deadline timestamptz := clock_timestamp() + interval '5 seconds';
BEGIN
  LOOP
    IF EXISTS (
      SELECT 1
      FROM pg_ls_dir('/tmp') AS files(name)
      WHERE files.name = '${name_one}'
    ) THEN
      RETURN;
    END IF;
    IF clock_timestamp() > v_deadline THEN
      RAISE EXCEPTION 'barrier timeout waiting for peer';
    END IF;
    PERFORM pg_sleep(0.02);
  END LOOP;
END;
\$\$;
COMMIT;
SQL

  local rc_one=0
  local rc_two=0
  timeout 20 docker exec -i "${CONTAINER_ID}" \
    psql -X -v ON_ERROR_STOP=1 -v VERBOSITY=verbose -U postgres -d gateway_test \
    < "${TMP_DIR}/${label}_1.sql" \
    > "${TMP_DIR}/${label}_1.log" 2>&1 &
  local pid_one=$!
  timeout 20 docker exec -i "${CONTAINER_ID}" \
    psql -X -v ON_ERROR_STOP=1 -v VERBOSITY=verbose -U postgres -d gateway_test \
    < "${TMP_DIR}/${label}_2.sql" \
    > "${TMP_DIR}/${label}_2.log" 2>&1 &
  local pid_two=$!

  wait "${pid_one}" || rc_one=$?
  wait "${pid_two}" || rc_two=$?

  if grep -q 'barrier timeout waiting for peer' \
    "${TMP_DIR}/${label}_1.log" "${TMP_DIR}/${label}_2.log"; then
    cat "${TMP_DIR}/${label}_1.log" "${TMP_DIR}/${label}_2.log" >&2
    fail "${label}: concurrent sessions did not reach the barrier in time"
  fi
  if [[ "${rc_one}" -ne 0 && "${rc_two}" -ne 0 ]]; then
    cat "${TMP_DIR}/${label}_1.log" "${TMP_DIR}/${label}_2.log" >&2
    fail "${label}: both concurrent owner removals failed"
  fi
  if [[ "${rc_one}" -eq 0 && "${rc_two}" -eq 0 ]]; then
    cat "${TMP_DIR}/${label}_1.log" "${TMP_DIR}/${label}_2.log" >&2
    fail "${label}: both concurrent owner removals committed"
  fi
  # With ON_ERROR_STOP a SQL script error exits 3. A timeout or a lost
  # connection cannot establish the ownership invariant.
  local loser=1 rc="${rc_one}" expected
  if (( rc_one == 0 )); then
    loser=2
    rc="${rc_two}"
  fi
  case "${isolation}" in
    "READ COMMITTED") expected=23514 ;;
    "REPEATABLE READ") expected=40001 ;;
    *) fail "unsupported isolation level: ${isolation}" ;;
  esac
  if [[ "${rc}" -ne 3 ]] || ! grep -Eq "^ERROR:[[:space:]]+${expected}:" "${TMP_DIR}/${label}_${loser}.log"; then
    cat "${TMP_DIR}/${label}_${loser}.log" >&2
    fail "${label}: expected psql exit 3 with SQLSTATE ${expected}, got exit ${rc}"
  fi

}

assert_owner_count() {
  local label="$1"
  local tenant_id="$2"
  local expected="$3"
  local actual
  actual="$(docker exec "${CONTAINER_ID}" \
    psql -X -At -v ON_ERROR_STOP=1 -U postgres -d gateway_test -c \
    "SELECT count(*)
       FROM memberships m
       JOIN users u ON u.id = m.user_id
      WHERE m.tenant_id = '${tenant_id}'
        AND m.role = 'owner';")"
  if [[ "${actual}" != "${expected}" ]]; then
    fail "${label}: expected ${expected} remaining owner(s), found ${actual}"
  fi
}

# Scenario 1: READ COMMITTED owner removals on the same group tenant.
psql_exec >/dev/null <<'SQL'
BEGIN;
INSERT INTO users (id) VALUES
  ('10000000-0000-4000-8000-000000000001'),
  ('10000000-0000-4000-8000-000000000002');
INSERT INTO external_references (user_id, issuer, subject) VALUES
  ('10000000-0000-4000-8000-000000000001', 'https://idp-a.example.test', 'concurrency-rc-1'),
  ('10000000-0000-4000-8000-000000000002', 'https://idp-a.example.test', 'concurrency-rc-2');
INSERT INTO tenants (id, kind) VALUES
  ('10000000-0000-4000-8000-000000000011', 'group');
INSERT INTO memberships (tenant_id, user_id, role) VALUES
  ('10000000-0000-4000-8000-000000000011', '10000000-0000-4000-8000-000000000001', 'owner'),
  ('10000000-0000-4000-8000-000000000011', '10000000-0000-4000-8000-000000000002', 'owner');
COMMIT;
SQL

run_concurrent_pair \
  "read_committed" \
  "READ COMMITTED" \
  "DELETE FROM memberships WHERE tenant_id = '10000000-0000-4000-8000-000000000011' AND user_id = '10000000-0000-4000-8000-000000000001';" \
  "DELETE FROM memberships WHERE tenant_id = '10000000-0000-4000-8000-000000000011' AND user_id = '10000000-0000-4000-8000-000000000002';"
assert_owner_count "read_committed" "10000000-0000-4000-8000-000000000011" 1

# Scenario 2: REPEATABLE READ owner removals on the same group tenant.
psql_exec >/dev/null <<'SQL'
BEGIN;
INSERT INTO users (id) VALUES
  ('20000000-0000-4000-8000-000000000001'),
  ('20000000-0000-4000-8000-000000000002');
INSERT INTO external_references (user_id, issuer, subject) VALUES
  ('20000000-0000-4000-8000-000000000001', 'https://idp-a.example.test', 'concurrency-rr-1'),
  ('20000000-0000-4000-8000-000000000002', 'https://idp-a.example.test', 'concurrency-rr-2');
INSERT INTO tenants (id, kind) VALUES
  ('20000000-0000-4000-8000-000000000011', 'group');
INSERT INTO memberships (tenant_id, user_id, role) VALUES
  ('20000000-0000-4000-8000-000000000011', '20000000-0000-4000-8000-000000000001', 'owner'),
  ('20000000-0000-4000-8000-000000000011', '20000000-0000-4000-8000-000000000002', 'owner');
COMMIT;
SQL

run_concurrent_pair \
  "repeatable_read" \
  "REPEATABLE READ" \
  "DELETE FROM memberships WHERE tenant_id = '20000000-0000-4000-8000-000000000011' AND user_id = '20000000-0000-4000-8000-000000000001';" \
  "DELETE FROM memberships WHERE tenant_id = '20000000-0000-4000-8000-000000000011' AND user_id = '20000000-0000-4000-8000-000000000002';"
assert_owner_count "repeatable_read" "20000000-0000-4000-8000-000000000011" 1

# Scenario 3: REPEATABLE READ owner removals through account cascade deletes.
psql_exec >/dev/null <<'SQL'
BEGIN;
INSERT INTO users (id) VALUES
  ('30000000-0000-4000-8000-000000000001'),
  ('30000000-0000-4000-8000-000000000002');
INSERT INTO external_references (user_id, issuer, subject) VALUES
  ('30000000-0000-4000-8000-000000000001', 'https://idp-a.example.test', 'concurrency-cascade-1'),
  ('30000000-0000-4000-8000-000000000002', 'https://idp-a.example.test', 'concurrency-cascade-2');
INSERT INTO tenants (id, kind) VALUES
  ('30000000-0000-4000-8000-000000000011', 'group');
INSERT INTO memberships (tenant_id, user_id, role) VALUES
  ('30000000-0000-4000-8000-000000000011', '30000000-0000-4000-8000-000000000001', 'owner'),
  ('30000000-0000-4000-8000-000000000011', '30000000-0000-4000-8000-000000000002', 'owner');
COMMIT;
SQL

run_concurrent_pair \
  "cascade_repeatable_read" \
  "REPEATABLE READ" \
  "DELETE FROM users WHERE id = '30000000-0000-4000-8000-000000000001';" \
  "DELETE FROM users WHERE id = '30000000-0000-4000-8000-000000000002';"
assert_owner_count "cascade_repeatable_read" "30000000-0000-4000-8000-000000000011" 1

echo "PASS: concurrent owner removals leave at least one owner (READ COMMITTED, REPEATABLE READ, cascade)"
