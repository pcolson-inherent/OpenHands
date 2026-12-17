# groups/pgstore: effective memberships (issue #11 / T05)

`pgstore.Store` implements `groups.Storage` on PostgreSQL. This note covers the
opt-in use of the `effective_memberships` view from migration
`0011_group_sync`. The lifecycle rules, HTTP contract and the other adapter
rules are in `../README.md`.

## Mounting

```go
// Manual memberships only (unchanged behavior). Migration 0011 not required.
store, err := pgstore.New(db)

// Manual + synchronized memberships. Requires migrations 0001, 0002 and 0011.
store, err := pgstore.New(db, pgstore.WithEffectiveMemberships())
```

Signature: `func New(db *sql.DB, opts ...Option) (*Store, error)` and
`func WithEffectiveMemberships() Option`. Existing `pgstore.New(db)` calls
compile and behave as before. A nil option is rejected.

Without the option the store never reads `synced_memberships` or the view, so a
synchronized row grants nothing, and `0011` may be absent or present.

## Behavior with `WithEffectiveMemberships`

| Operation | Source of the role |
|---|---|
| `ListGroupsForMember`, `GetGroupForMember` | `effective_memberships` (one row per tenant and user, strongest active role) |
| `UpdateGroupName` | effective role must be `owner` or `admin` |
| `ArchiveGroup` | the **manual** membership must be `owner` |

- The view already ignores expired synchronized rows (`expires_at` must be
  strictly after the statement timestamp), personal tenants and synchronized
  owners. A revoked (deleted) or expired synchronized row therefore stops
  granting access on the next statement. A manual row in the same tenant keeps
  working and is never erased by synchronization.
- A user with a manual `reader` and a synchronized `admin` is an `admin`; with a
  manual `admin` and a synchronized `reader` also `admin` (strongest wins).
- Archiving is manual-owner only. A synchronized role, or an `admin`/`member`
  obtained through synchronization, gets `ErrForbidden`; a caller with no
  effective membership gets `ErrNotFound`, as for any non-member. Archiving
  the group does not depend on synchronized state.
- Unknown groups, personal tenants, other tenants, unprovisioned accounts and
  expired or revoked synchronized access are all `ErrNotFound`: no tenant is
  disclosed across the boundary. Archived groups remain listed; rename on an
  archived group is `ErrArchived` for an effective owner or admin.
- `CreateGroupWithOwner` is unchanged: it writes a manual owner membership.

## Locking

Rename and archive keep the existing order: group tenant row `FOR UPDATE`, then
the actor's manual membership row `FOR UPDATE` (if any), then the decision and
the write in the same transaction. In effective mode the role is then read from
the view in a fresh statement.

Synchronized rows are deliberately not row-locked. Migration 0011's trigger
takes the tenant row `FOR NO KEY UPDATE` on every write to
`synced_memberships`, which conflicts with the tenant lock held by rename and
archive. A synchronized demotion, revocation or expiry update either committed
before the transaction obtained the tenant lock (and the view read sees it) or
waits until the rename or archive ends. This keeps the TOCTOU guarantees and
avoids reversing the writer's synced-row-then-tenant lock order. Deadlock
victims (`40P01`) are retried at most twice, as before. Listing and
consultation are single statements, so tenant, role and expiry come from one
snapshot.

## Failure mode

With the option but without migration 0011 the view is missing: every operation
returns a PostgreSQL error (not a domain sentinel), which the service collapses
to `ErrUnavailable` (503). Nothing is granted and nothing is written.

## Tests

`sync_test.go` plus the effective variants of the rename lock test run against
the ephemeral PostgreSQL container described in `../README.md`:

```sh
cd gateway
PATH=/tmp/opencode/gotool/go/bin:$PATH go vet ./...
GROUPS_PG_REQUIRED=1 go test -race -count=1 ./internal/groups/...
```

They cover default behavior ignoring synchronized rows and not needing 0011,
strongest-role merging, expiry, revocation and renewal, manual rows surviving
synchronized expiry, archive limited to the manual owner, cross-tenant and
personal-tenant non-disclosure, fail-closed behavior without 0011, rename
waiting for a synchronized writer (demotion, revocation, expiry), a synchronized
writer waiting for an in-flight rename, and the service over a real database.
