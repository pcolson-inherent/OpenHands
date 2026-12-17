# Group tenant lifecycle (issue #8 / T02)

Autonomous part of
[`pcolson-inherent/OpenHands#8`](https://github.com/pcolson-inherent/OpenHands/issues/8):
group tenant creation, rename, listing and archival behind testable storage and
server-verified identity ports. It lives in the managed-mode Go gateway module
from issue #3 (`github.com/pcolson-inherent/openhands/gateway`) and expects the
PostgreSQL schema from issue #4 plus this lot's `0002_groups` migration; this
branch adds only `gateway/internal/groups/` and
`gateway/migrations/sql/0002_groups.{up,down}.sql` and does not modify the
module, router or the issue #4 migration.

## Rules implemented

- **Explicit creation authorization**: `NewService` refuses a nil
  `CreationAuthorizer`; `DenyAllCreation` refuses everyone and
  `NewCreationAllowlist` allows only listed issuer/subject identities. Only a
  nil return from `AuthorizeGroupCreation` permits creation. A policy outage
  (`ErrUnavailable`) maps to 503; any other policy error denies with 403.
- **Atomic initial owner**: the service makes a single
  `Storage.CreateGroupWithOwner(ctx, group, owner, RoleOwner)` call. The storage
  adapter owns the transaction that inserts the `group` tenant and the
  `owner` membership together; a failure leaves neither row.
- **Stable UUID**: the server generates a canonical lowercase RFC 4122 v4 UUID
  (`newUUID`). Clients cannot supply an id (`{"id":...}` is rejected). Rename
  updates only the name and timestamps; the UUID and therefore all resource
  links keyed by it stay stable.
- **Rename / archive permissions (aligned with issue #9)**: owners and
  administrators (`Role.CanRenameGroup`) may rename. Only the owner
  (`Role.CanArchiveGroup`) may archive; administrators get `ErrForbidden` and
  cannot archive. Members and readers get 403 on both; a non-member, personal
  tenant or unknown group gets 404, indistinguishable from each other. The same
  predicates are enforced by `groups.Storage` adapters atomically in storage.
- **Archive refuses new activity**: `EnsureActivityAllowed` returns
  `ErrArchived` for archived groups. Rename is refused with `ErrArchived`.
  Archiving is idempotent for the owner (a repeat returns the already archived
  group without a write, while an administrator is still refused). Listing
  still includes archived groups with `archived: true`.
- **No cross-tenant or personal-tenant mutation**: every read/write is scoped by
  membership and `KindGroup`. A personal tenant (`KindPersonal`), an unknown
  group and a group the caller does not belong to are all `ErrNotFound` (404);
  the service filters personal tenants out of lists even if an adapter returns
  one by mistake.
- **Name normalization**: valid UTF-8, no control characters, outer whitespace
  trimmed, 1 to 100 runes after trimming. Blank, control-character, too long or
  invalid UTF-8 names are `ErrInvalidName` (400). Names are not unique; the
  UUID is the identity.

## HTTP contract

Routes are registered by `(*Handler).Register(mux)` on `/v1/groups` and
`/v1/groups/`:

| Method | Path | Success | Body |
|---|---|---|---|
| `POST` | `/v1/groups` | `201` + `Location: /v1/groups/{id}` | `{"name":"..."}` |
| `GET` | `/v1/groups` | `200` | `{"groups":[{...,"role":"owner"}]}` |
| `PATCH` | `/v1/groups/{group_id}` | `200` | `{"name":"..."}` |
| `DELETE` | `/v1/groups/{group_id}` | `200` | archived group |

`GET /v1/groups` returns only groups the verified caller belongs to, never
personal tenants, sorted by `created_at` then `id`. Group JSON is:

```json
{
  "id": "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f",
  "name": "Platform",
  "archived": false,
  "archived_at": null,
  "created_at": "2026-12-17T10:00:00Z",
  "updated_at": "2026-12-17T10:00:00Z"
}
```

List items additionally carry `"role"`. Responses use `Cache-Control: no-store`,
`X-Content-Type-Options: nosniff` and a server-generated `X-Request-Id`
(inbound values are ignored). Request bodies must be `application/json`, at most
4 KiB, one object, no unknown fields.

Errors are RFC 9457 `application/problem+json` with
`{code,title,status,request_id}` and never include identity, names, tokens or
upstream error text:

| Status | Code | When |
|---|---|---|
| `400` | `invalid_tenant` | path is not a canonical lowercase UUID (nil UUID rejected) |
| `400` | `invalid_name` | invalid group name |
| `400` | `invalid_request` | wrong content type, malformed/oversized/unknown-field JSON |
| `401` | `unauthenticated` | no verified identity, or authenticator returned `ErrUnauthenticated` |
| `403` | `forbidden` | creation policy denied, or member without the required role (admin cannot archive) |
| `404` | `not_found` | unknown group, non-member, personal tenant, unknown route |
| `405` | `method_not_allowed` | wrong method, with `Allow` header |
| `409` | `archived` | rename attempted on an archived group |
| `503` | `unavailable` | authenticator or storage outage, unclassified error |

Evaluation order is: method/path match, authentication (401), path syntax
(400), body decoding (400), then storage. Authentication reads only the
handler's `Authenticator`; no browser header (`X-User`, `X-Forwarded-*`,
`X-Tenant-Id`, `Authorization`, ...), query parameter or body field can change
identity, tenant or destination.

## Branching contracts

### Storage adapter (issue #4 migrations / PostgreSQL)

The concrete adapter is `gateway/internal/groups/pgstore` (package `pgstore`),
using only `database/sql`; tests use `github.com/jackc/pgx/v5/stdlib` v5.13.0.
It implements `groups.Storage` over the `users`, `external_references`,
`tenants` and `memberships` tables:

- Resolve the verified `groups.Identity` by the unique `(issuer, subject)`
  pair; never by email or display name.
- `CreateGroupWithOwner`: one transaction inserting a group tenant and its
  owner membership. Invalid roles, a non-owner role failing the deferred owner
  invariant, a duplicate id or any statement failure rolls both rows back.
  Unprovisioned accounts return `ErrForbidden` and create nothing. Never create
  a personal tenant.
- `GetGroupForMember`: join membership and require `tenants.kind = 'group'`.
  Return `ErrNotFound` for unknown id, personal tenant or non-member so the
  existence of another tenant is never disclosed.
- `UpdateGroupName` / `ArchiveGroup`: open a transaction, lock the group tenant
  row `FOR UPDATE`, lock the actor membership row `FOR UPDATE`, then check the
  role (rename: owner or admin; archive: owner only) and lifecycle predicate
  before writing. This closes the read-to-write TOCTOU gap and serializes
  concurrent role changes and archiving. Rename returns `ErrArchived` on an
  archived group; archive returns `ErrForbidden` for an administrator and is
  idempotent for the owner without rewriting timestamps.
- `ListGroupsForMember`: return only group tenants the account belongs to,
  including archived ones; exclude personal tenants.
- Return the package sentinels for expected outcomes; return any other error
  for outages. The service collapses unknown errors to `ErrUnavailable`.
- Keep the personal-tenant uniqueness constraint and the membership foreign
  keys from issue #4 intact; the adapter never touches personal tenants.

### Migration `0002_groups`

`gateway/migrations/sql/0002_groups.up.sql` adds `tenants.name`,
`updated_at` (non-null, default `now()`) and `archived_at`. Existing group
tenants are backfilled with a deterministic `Group <uuid>` name and
`updated_at = created_at`; existing personal tenants keep `name` and
`archived_at` null. Constraints require a non-blank group name of at most 100
characters, forbid a group name on personal tenants, and forbid archiving a
personal tenant. `0002_groups.down.sql` drops the constraints and columns,
preserving the 0001 tables and rows. Migration 0002 runs in one transaction;
around its backfill UPDATE it disables the 0001 deferred membership trigger to
avoid pending trigger events blocking the subsequent ALTER TABLE, then
re-enables it before commit.

### Router and OpenAPI (issue #3)

- Import `github.com/pcolson-inherent/openhands/gateway/internal/groups` from
  the gateway module. Mount `groups.Handler` on `/v1/groups` and
  `/v1/groups/` (for example with `(*Handler).Register(mux)` on an outer mux,
  or directly in the gateway router before its 404 fallback).
- Adapt the existing server-side `httpapi.Authenticator` to
  `groups.Authenticator`: map `httpapi.Identity` to `groups.Identity{Issuer,
  Subject}`, `httpapi.ErrUnauthenticated` to `groups.ErrUnauthenticated`, and
  any other error to `groups.ErrUnavailable`. Never synthesize identity from
  headers or query parameters.
- Extend the versioned OpenAPI document with the four paths, request/response
  schemas, `Location` header, and the group problem codes
  `invalid_request`, `invalid_name`, `archived`, `not_found`,
  `method_not_allowed` (plus the existing `invalid_tenant`, `unauthenticated`,
  `forbidden`, `unavailable`). Every non-public operation must keep declaring
  `401`, `403` and `503` as required by the issue #3 contract test; add the new
  documented responses to that contract test's scenarios.
- Wire the group service's storage/authorizer into gateway startup without a
  permissive default. Readiness can include a storage check; fail closed when
  storage or identity is unavailable.

### Kagent and local mode

- Group lifecycle endpoints operate only on tenant/membership metadata in
  storage and never execute an agent, call a model, or contact any direct
  runtime backend. In managed mode, all actual execution (sessions, messages,
  tools) remains delegated to kagent by the kagent lots.
- Before any kagent-backed activity, call
  `Service.EnsureActivityAllowed(ctx, actor, groupID)`. This local gate checks
  membership and archival without contacting kagent, so a cross-tenant or
  archived request is refused even while kagent is unavailable. If kagent is
  unavailable the caller still returns 503 and must never fall back to another
  backend.
- Never import or alter the local mode. The package belongs only to the
  managed-mode gateway module; local mode stays separate and untouched.

## Out of scope / limits

- The issue #4 foundation migration (`0001`) and gateway module wiring
  (`go.mod`, router, OpenAPI, startup); the `pgx` requirement is documented for
  integration but not added to `gateway/go.mod` by this branch.
- Full role matrix and role-specific activity rights (issue #9); this lot
  applies the owner-only archival and owner/admin rename rules for groups.
- Membership management, leaving and ownership transfer (issue #10), Keycloak
  group sync (issue #11), per-request SQL tenant context/RLS (issue #12).
- OIDC/session establishment (issues #5/#6), personal tenant provisioning
  (issue #7), Canvas group screens (issue #21) and kagent session execution.
- Invitations, name uniqueness/conflict handling and audit event storage
  (audit lot O01); the handler emits one access log line with route, status and
  request id only.

## Tests

In-memory TDD tests in `service_test.go` and `http_test.go` plus white-box UUID
generation tests in `id_test.go` cover explicit creation authorization, atomic
owner creation, stable UUID on rename, archived activity refusal, cross-tenant
and personal-tenant refusal, owner/admin rename and owner-only archive rights,
input validation, method negotiation, untrusted headers/query, error
normalization and response security headers.

`pgstore` tests run against a real ephemeral PostgreSQL 18 container
(`postgres:18-alpine`, override with `POSTGRES_IMAGE`) on a loopback random
port with a random password and no persistent volume, removed on exit. Each
test gets a fresh database. Without Docker they skip unless
`GROUPS_PG_REQUIRED=1`. They cover migration 0002 on old groups and personal
tenants, constraint enforcement, rollback and reapply, atomic group+owner
creation, storage-level role checks, row-lock serialization of rights and
archiving, service integration and non-disclosure.

Because this branch does not own `gateway/go.mod`, the module and
`internal/tenant` package from issue #3 are kept untouched and the package is
tested by copying the gateway module and migrations outside the repository:
archive `173882e`'s `gateway/`, archive `d7dad47`'s `gateway/migrations/`,
copy this branch's `gateway/internal/groups/` and
`gateway/migrations/sql/0002_groups.{up,down}.sql`, then add
`github.com/jackc/pgx/v5 v5.13.0` to the temporary module and run:

```sh
cd gateway
go vet ./...
GROUPS_PG_REQUIRED=1 go test -race -count=1 ./internal/groups/...
```

Once the module branch is integrated, run `go test -race -count=1 ./...` from
`gateway/` with `github.com/jackc/pgx/v5 v5.13.0` in `go.mod`.
