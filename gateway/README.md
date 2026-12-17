# Managed-mode gateway

Go module that fronts Agent Canvas in the multi-user (managed) deployment.
It is separate from the local mode, which is untouched.

The gateway provides probes, a versioned HTTP contract and explicit tenant
selection. Migration 0001 supplies account and membership storage. The binary
offers opt-in browser login. Execution remains disabled pending kagent integration.

## Account provisioning

At startup the gateway parses the account policy. After OIDC verification
`provision.NewSessionCreator` provisions the account before issuing a session.
`personal` and `both` create one private space per issuer and subject pair.
`groups` creates the account alone. Switching policies preserves existing
data. Check membership separately for every tenant request.

Run `PROVISION_PG_REQUIRED=1 go test -race -count=1 ./...` from this directory
with Docker to require the PostgreSQL contract and concurrency tests. Each
test gets a fresh database in a disposable container.

## Contract

`api/openapi.json` (OpenAPI 3.1, `info.version` 1.x, paths under `/v1`) is the
source of truth and is embedded and served at `GET /v1/openapi.json`.

| Route | Purpose |
|---|---|
| `GET /healthz` | Liveness. No dependency check. |
| `GET /readyz` | 200 only when every dependency is usable, else 503 listing failing check names. |
| `GET /v1/openapi.json` | The contract. |
| `GET /v1/tenants/{tenant_id}/agents` | Business route. `tenant_id` is a nonzero canonical lowercase UUID, never defaulted. |

Readiness informs the orchestrator. Each request independently checks the
dependencies it uses. A 401 carries the private `Session realm="canvas"`
challenge for clients to initiate web login and obtain a session cookie.

Business routes evaluate, in order: authentication (401), tenant syntax (400),
tenant authorization (403), kagent (503 when unavailable). Errors are RFC 9457
`application/problem+json` with a closed `code` set and a server-generated
`request_id`. A tenant the caller may not use and a tenant that does not exist
both answer 403.

## Trust rules

- Identity comes only from the server-side `Authenticator`. No browser identity header
  (`X-User`, `X-Forwarded-*`, `X-Tenant-Id`, `Authorization`, ...) is read by
  the HTTP layer.
- The tenant comes only from the request path.
- The kagent destination comes only from `GATEWAY_KAGENT_URL`. There is no
  default and no request field can change it.
- Any port failure that is not an explicit 401/403 becomes 503. There is no
  fallback backend.

## Configuration

| Variable | Required | Notes |
|---|---|---|
| `GATEWAY_KAGENT_URL` | yes | Absolute http(s) URL, no credentials, query or fragment. |
| `GATEWAY_LISTEN_ADDR` | no | Defaults to `:8080`. |
| `GATEWAY_AUTH_ENABLED` | no | Exactly `true` or `false`. Defaults to `false`. |

## OIDC login

With authentication disabled the gateway mounts no browser endpoints.
With `GATEWAY_AUTH_ENABLED=true`, set the following values before startup.

| Variable | Required | Meaning |
|---|---|---|
| `GATEWAY_OIDC_ISSUER_URL` | yes | Exact HTTPS Keycloak realm issuer. |
| `GATEWAY_OIDC_CLIENT_ID` | yes | Gateway client registered with the provider. |
| `GATEWAY_OIDC_CLIENT_SECRET` | for confidential clients | Supply through a secret manager. |
| `GATEWAY_PUBLIC_ORIGIN` | yes | Single HTTPS origin without a trailing slash or path. |
| `GATEWAY_ACCOUNT_POLICY` | yes | One of `personal`, `groups`, `both`. |
| `GATEWAY_GROUP_CREATORS` | no | JSON array of exact `[issuer, subject]` pairs for this issuer. Empty or unset denies group creation. |
| `GATEWAY_DATABASE_URL` | yes | PostgreSQL DSN. Configure TLS verification explicitly for remote databases. |
| `GATEWAY_SESSION_KEY` | yes | At least 32 random bytes in standard base64, shared across replicas. |
| `GATEWAY_MAX_SESSIONS` | yes | Positive capacity across replicas. |
| `GATEWAY_MAX_LOGIN_TRANSACTIONS` | yes | Positive capacity for pending logins across replicas. |
| `GATEWAY_DB_MAX_CONNS` | no | PostgreSQL pool size per replica, default 10. |
| `GATEWAY_LOGIN_STARTS_PER_PEER` | no | Positive per-minute limit, default 60. |
| `GATEWAY_LOGIN_STARTS_TOTAL` | no | Per-minute limit at least as large as the peer limit, default 800. |

Apply migrations 0001 and 0003 before startup. For `groups` or `both`, also
apply 0002, 0027 and 0046 after 0001 (0046 after 0027). Existing session tables can stay in place. The gateway checks for the
required tables, column names and types. It never runs migrations or validates
every database constraint. Terminate TLS at the
ingress and keep the HTTP listener private. Register the public origin plus
`/auth/callback` as the exact redirect URI. Serve the four routes on that origin.

- `GET /auth/login` starts Authorization Code with PKCE.
- `GET /auth/callback` consumes the transaction, verifies identity and provisions the account.
- `GET /auth/session` returns the profile and CSRF token for a valid session.
- `POST /auth/logout` revokes the session. Include Origin and `X-CSRF-Token`.

With managed authentication enabled, the agents route returns 401 without a
session and 403 for an unknown tenant, missing membership, excluded policy or
archived group. The gateway rechecks group membership under the archive lock.
Authorization and catalog lookup share a ten-second deadline. A permitted
request reaches the unavailable kagent adapter and returns 503. With healthy
PostgreSQL, only kagent fails readiness. No execution backend is available.

Configure Keycloak to issue ID tokens with the gateway client as the sole
audience. Each replica defaults to 60 starts per socket peer (LoginStartsPerPeer)
and 800 overall (LoginStartsTotal) per fixed minute. Excess requests return
429 before discovery or storage. The database enforces the configured pending login limit.
Slow provider discovery can delay reservations across windows. If the
store fills after recovery, new logins receive 503 until space is available.
The response distinguishes pending transaction capacity, active session capacity
and failure to store a pending login. No storage diagnostic is sent to the browser.
Adjust both limits for custom TTLs, store capacity and replica count.
Behind a reverse proxy all clients sharing its address share this budget.
Apply per-client limits at the ingress and size the shared budget before
rollout. Browser forwarding headers do not determine the peer.

## Tests

```sh
cd gateway
go vet ./...
go test -race -count=1 ./...
```

Go 1.26 or later is required. The OIDC package uses go-oidc and oauth2.
`internal/httpapi/contract_test.go` drives the real handler and checks that
every response documented in `openapi.json` is produced, that nothing
undocumented is returned, and that the `Problem.code` enum matches the codes
emitted (401, 403, 503 and 400 included).

## Revocable web sessions

Migration 0003 adds shared sessions and single-use OIDC transactions.
Migration 0002 adds group metadata. Configure both stores with
positive capacity limits and the same secret key material across replicas.
Schedule transaction cleanup with PurgeExpired and run the session manager
with the server context. Changing the key invalidates pending logins.

The browser receives an opaque Secure, HttpOnly, SameSite=Lax cookie.
The default lifetimes are eight hours absolute and thirty minutes idle.
Rotation happens after fifteen minutes with ten seconds of overlap.
During overlap, any holder of the previous cookie can recover the same
successor on either replica. This does not extend the deadline.
A later replay revokes the session. Mutations require an allowed origin
and a session-bound CSRF token. WebSocket handshakes require Origin.
Local logout cancels local streams immediately. Other replicas recheck
on a five-second sweep by default. Profile fields including email and
groups remain readable in PostgreSQL. Restrict database access and purge
expired records. Provider logout and token refresh remain separate work.

Run the suite from gateway with Docker to require both durable stores.

```sh
GATEWAY_PG_REQUIRED=1 SESSION_PG_REQUIRED=1 PROVISION_PG_REQUIRED=1 go test -race -count=1 ./...
```

## Group membership audit

Apply migrations `0027_audit` and `0046_audit_denial_aggregation` before
starting managed mode with policy `groups` or `both`. Grant the gateway role
SELECT and INSERT on audit_events, and SELECT, INSERT and UPDATE on
audit_denial_windows (no DELETE). Keep purge privileges on a separate platform
role. Allowed changes and their audit entries commit together. Access denials
are logged after rollback. If the journal is unavailable, the gateway rejects
changes and still denies unauthorized requests. Personal-only deployments do not
require these migrations.

Repeated refusals are bounded: for one account, tenant, operation and reason, the
first refusal of each one-hour window is an audit event and the repeats only
increment a counter shown as `repeat_count` on that event. PostgreSQL serializes updates across
replicas. Authorized changes and reads keep one event each.
The gateway logs `audit journal counters` every minute while they change, with
refusals written, refusals counted and failed writes (level WARN) as separate
numbers. Migration 0046 does not replace the purge function: it can be applied
before or after 0028, and its counters leave with the events they count when the
purge runs.

## Optional OIDC group synchronization

For `groups` or `both`, apply migration 0011 after 0001 and 0002. Set
`GATEWAY_GROUP_MAPPINGS` to an array of exact issuer, OIDC group ID, group
tenant UUID and maximum role tuples. For example, a single mapping looks like

```json
[["https://sso.example/realms/canvas","/team-a","3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f","member"]]
```

Allowed roles are reader, member and admin. Duplicate keys and foreign issuers
prevent startup. An unset variable disables synchronization. An empty array
reconciles all accounts to zero synchronized grants at their next login.
Each verified login replaces only that account's synchronized grants. A grant
expires after 15 minutes without another OIDC login. Session cookie rotation
does not extend access. The gateway needs SELECT, INSERT and DELETE on
synced_memberships, SELECT on effective_memberships and row locking privileges
on users and tenants. Keep the same configuration on every replica.

### Audit log access

`GET /v1/tenants/{tenant_id}/audit` requires an owner or administrator of
an active group. The route checks the current role on each page. With OIDC
group synchronization enabled it reads `effective_memberships`. Archived
groups, personal spaces and unrelated accounts receive the same 403.

Set `GATEWAY_AUDIT_RETENTION_DAYS` to an integer from 30 to 3650. The default
is 365. The API hides older events immediately. Physical deletion is done by
the separate `audit-purge` job described below, with the same retention
period. No deletion job runs inside the gateway. Keep an ingress rate limit because a caller can vary the tenant identifier to start new counters.

### Periodic audit purge

Deleting expired events is a platform job, not a gateway task: until it runs,
expired events are hidden by the API but stay in the table. **Schedule it
before production.** Without it the journal grows without bound.

Prerequisites:

1. Apply migration `0028_audit_purge_minimum_retention` after `0027_audit`.
   It makes `audit_purge_before()` refuse, in SQL, any cutoff younger than 30
   days (720 hours, counted from the database clock), the future, `infinity`
   and NULL, for every caller. It replaces the function body only: owner,
   `SECURITY DEFINER`, search path and grants are unchanged and nothing is
   granted by the migration. Roll it back with
   `0028_audit_purge_minimum_retention.down.sql`, which restores the 0027 body.
2. Create a login role for the job and give it `EXECUTE` on the function and
   nothing else. The gateway keeps `INSERT` and `SELECT`:

   ```sql
   GRANT EXECUTE ON FUNCTION audit_purge_before(timestamptz) TO gateway_audit_purge;
   GRANT INSERT, SELECT ON audit_events TO gateway_app;
   ```

`go build ./cmd/audit-purge` produces a binary that purges once and exits. It
reads two variables:

| Variable | Meaning |
|---|---|
| `GATEWAY_AUDIT_PURGE_DATABASE_URL` | Required. Connection string of the purge role. A secret of its own, never the value of `GATEWAY_DATABASE_URL` (the command refuses an identical value). |
| `GATEWAY_AUDIT_RETENTION_DAYS` | The gateway's variable: 30 to 3650 whole days, 365 when unset. Give the job the same value as the gateway. |

It logs `audit purge done deleted=N ...` on stderr and exits 0. Exit 1 reports an unsuccessful or unconfirmed run. A connection loss after
commit can leave the outcome unknown. Exit 2 reports invalid configuration. Logs never
contain the connection string. A run is idempotent: run it again after a
failure.

The cutoff is the retention counted back from the earlier of the host clock and
the database clock, so it is never ahead of the clock the 30 day floor is
checked against. A host whose clock differs from the database by more than one
minute purges nothing and fails: keep both on NTP.

Example schedule, daily at 03:17 UTC, as a Kubernetes CronJob (an example to
adapt, nothing in this repository deploys it; the image and secret names are
yours):

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: gateway-audit-purge
spec:
  schedule: "17 3 * * *"
  timeZone: Etc/UTC
  concurrencyPolicy: Forbid
  successfulJobsHistoryLimit: 3
  failedJobsHistoryLimit: 3
  jobTemplate:
    spec:
      backoffLimit: 2
      activeDeadlineSeconds: 900
      template:
        spec:
          restartPolicy: Never
          containers:
            - name: audit-purge
              image: registry.example/gateway-audit-purge:1.0.0   # built from ./cmd/audit-purge
              env:
                - name: GATEWAY_AUDIT_RETENTION_DAYS
                  value: "365"                                     # same as the gateway
                - name: GATEWAY_AUDIT_PURGE_DATABASE_URL
                  valueFrom:
                    secretKeyRef:
                      name: gateway-audit-purge-db                 # not the gateway's secret
                      key: url
```

A systemd timer or any scheduler that runs the binary with those two variables
works the same way. Alert on a failed run: a job that keeps failing leaves
expired events in the table.
