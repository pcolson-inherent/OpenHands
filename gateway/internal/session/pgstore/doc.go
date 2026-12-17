// Package pgstore holds the durable, multi-replica PostgreSQL implementations
// of the two stores the gateway keeps between requests (issue #6):
//
//   - SessionStore implements session.Store (web sessions, cookie rotation,
//     revocation);
//   - TransactionStore implements oidc.TransactionStore (the login state,
//     nonce and PKCE verifier kept between /login and /callback).
//
// Both use database/sql only and need no driver at build time: the caller
// opens the *sql.DB (pgx v5 through github.com/jackc/pgx/v5/stdlib in the
// gateway) and owns its pool and lifetime. The schema is
// gateway/migrations/sql/0003_sessions.up.sql, which must already be applied.
//
// # Atomicity under concurrency
//
// Nothing relies on application locks, on process memory or on a read followed
// by a write, so any number of gateway replicas can share the database. All
// statements run at READ COMMITTED.
//
//   - Consumption. TransactionStore.Take is a single DELETE ... RETURNING:
//     among concurrent callers, on any replica, exactly one gets the row.
//   - Rotation. SessionStore.Rotate locks the session row (SELECT ... FOR
//     UPDATE), then reads the current key in a new statement, so a loser blocked
//     behind the winner sees the winner's committed key: compare-and-swap on the
//     key, one winner, the others get session.ErrStaleKey.
//   - Key uniqueness. Current and previous cookie digests live in one table
//     under one primary key, so a digest identifies at most one session, as a
//     current or as a previous key, never both. A competing insert waits for the
//     competing transaction and then fails: session.ErrConflict.
//   - Revocation. Deleting the session row cascades to its keys: the current
//     and the previous digests stop resolving together.
//   - Capacity. When a limit is configured, creators serialise on a
//     transaction level advisory lock for the count and the insert, so the
//     limit is exact and not just approximate.
//
// Timestamps are written by the caller (the manager's clock), never by the
// database clock, and are stored with the microsecond precision of PostgreSQL:
// a value read back is the written one rounded to the microsecond, in UTC.
//
// # What the database sees
//
//   - Cookie values: never, only their SHA-256 digest, produced by the
//     manager.
//   - OIDC access, refresh and ID tokens: only sealed by the manager
//     (session.Record.SealedTokens), opaque to this package.
//   - OIDC nonce, PKCE verifier, return path and binding hash: sealed by
//     TransactionStore with AES-256-GCM under a key derived from its Key, bound
//     to the row key so that a blob copied to another row cannot be opened.
//   - The profile (issuer, subject, email, name, groups, roles, provider session
//     id) is stored in clear: it is not a credential and revocation by identity
//     needs issuer and subject. It is personal data: apply the retention and the
//     database access rules that go with it.
//
// # Errors
//
// Sentinels of the interfaces are returned as such (session.ErrNotFound,
// ErrConflict, ErrFull, ErrStaleKey; oidc.ErrTransactionNotFound,
// ErrStoreFull). Every other error is a storage failure, to be treated as
// "unavailable" and never as "authenticated". Deadlocks and serialization
// failures are not retried here; they cannot arise between the statements of
// this package, which take row locks in one order (session row, then its keys).
//
// # Dependencies to add to gateway/go.mod at integration
//
// Only the tests import the driver. The gateway binary needs it when it opens
// the database (provision/pgstore already documents the same set):
//
//	github.com/jackc/pgx/v5 v5.13.0
//
// # Tests
//
// The tests start an ephemeral PostgreSQL container (default image
// postgres:18-alpine, override with POSTGRES_IMAGE) on 127.0.0.1 with a random
// port, name and password, no volume and a tmpfs data directory, create one
// database per test and remove the container at the end. No existing database
// is used. Without Docker the tests skip; set SESSION_PG_REQUIRED=1 (CI) to
// fail instead.
package pgstore
