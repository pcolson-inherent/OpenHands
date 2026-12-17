# Managed-mode gateway

Go module that fronts Agent Canvas in the multi-user (managed) deployment.
It is separate from the local mode, which is untouched.

The gateway provides probes, a versioned HTTP contract and explicit tenant
selection. Migration 0001 supplies account and membership storage. The binary
keeps login and kagent execution disabled until their adapters are wired.

## Account provisioning

After OIDC verification, wrap the session creator with
`provision.NewSessionCreator`. Parse the required policy at startup.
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

- Identity comes only from the server-side `Authenticator`. No browser header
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

With an invalid or missing configuration the process exits before opening a
listener. Until the identity, tenant and kagent adapters exist they are wired
to `httpapi.Unwired`: `/healthz` answers 200, `/readyz` answers 503 and every
business route answers 503.

## OIDC login

The handlers in [internal/oidc](internal/oidc/doc.go) implement Authorization
Code with PKCE. The executable keeps login disabled until managed startup
supplies the database, secret key and browser origin. Configure the exact Keycloak realm issuer, client ID and
public HTTPS callback URL. The default login transaction store supports one
replica only. Use a shared atomic transaction store before scaling out.

Configure Keycloak to issue ID tokens with the gateway client as the sole
audience. Each replica defaults to 60 starts per socket peer (LoginStartsPerPeer)
and 800 overall (LoginStartsTotal) per fixed minute. Excess requests return
429 before discovery or storage. The default store caps pending transactions at 10,000.
Slow provider discovery can delay reservations across windows. If the
store fills after recovery, new logins receive 503 until space is available.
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
Migration 0002 is reserved for group metadata. Configure both stores with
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
SESSION_PG_REQUIRED=1 PROVISION_PG_REQUIRED=1 go test -race -count=1 ./...
```
