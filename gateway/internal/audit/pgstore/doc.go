// Package pgstore is the durable PostgreSQL storage of the audit journal
// (issue #27). It implements audit.Appender, audit.Querier, audit.Purger and
// audit.MembershipSource with database/sql only: the caller opens the *sql.DB
// (pgx v5 through github.com/jackc/pgx/v5/stdlib in the gateway) and owns its
// pool and lifetime. The schema is gateway/migrations/sql/0027_audit.up.sql,
// which must already be applied; the membership source also reads the
// memberships table of 0001_identity_tenancy.
//
// The package adds no route and does not change the audit core: it is the
// storage the core was written against, and audittest.RunStoreSuite passes on
// it unchanged.
//
// # What is stored
//
// One row per audit.Event in audit_events, in typed columns only: UUIDs, a
// timestamp, closed codes and the two roles of a membership change. There is
// no message, map or error text column, so a prompt, a token or a secret has
// nowhere to be written. Append refuses (audit.ErrInvalidEntry) whatever does
// not fit its type before it reaches the database, and the table constraints
// refuse the same states from any other writer.
//
// # Appending
//
// Appender writes one row with INSERT ... ON CONFLICT (id) DO NOTHING and
// reports audit.ErrDuplicate when the id exists. No failing statement is ever
// sent for a duplicate or for an invalid event, so Appender can run inside a
// caller's transaction (NewAppender over a *sql.Tx) without aborting it: the
// event then commits or rolls back with the caller's own change, for instance
// a role change. Over a *sql.DB the statement is durable when Append returns;
// over a *sql.Tx it is durable when the caller commits, which is the caller's
// to check.
//
// # Bounded refusals
//
// DenialAppender is the Appender the gateway uses for the journal it serves
// (migration 0046). An allowed event is written as above. A refusal is written
// once per (tenant, account, operation, reason, window): the first one is an
// ordinary immutable row, and the repeats of the window raise one counter row
// of audit_denial_windows that points at it, in the same single statement, so
// concurrent refusals of one process or of several replicas give one event and
// an exact count. Query returns the count with the first event (Event.Repeats,
// Event.LastRepeat), joined on the event id and the tenant. The counters are
// removed with the first event they count, by a trigger on audit_events that
// does not touch audit_purge_before().
//
// # Reading
//
// Query needs 0046 as well as 0027.
//
// Query always filters on the tenant, orders by (occurred_at, id) descending
// and pages by keyset: the cursor is "<microseconds>.<id>" of the last event
// returned, so a page boundary in a tie neither repeats nor skips an event and
// a concurrent insert does not shift later pages. A cursor is not tied to the
// query that issued it. Replayed against another tenant it can only move
// through that tenant's own events.
//
// Events are visible to a page walk in commit order, not in time order. An
// event committed after a reader passed its timestamp (a slow writer, or a
// replica whose clock lags) is not seen by that walk, and is never seen twice.
//
// # Retention and deletion
//
// DeleteBefore calls audit_purge_before(), the only way a row leaves the table.
// Triggers refuse every UPDATE, TRUNCATE and any DELETE outside that function,
// whoever issues them. What keeps a gateway role from deleting is privileges,
// not the trigger: give the gateway role INSERT and SELECT on audit_events and
// nothing else, and give EXECUTE on audit_purge_before(timestamptz) to the
// platform job's role only. The function is revoked from PUBLIC by the
// migration.
//
//	GRANT INSERT, SELECT ON audit_events TO gateway_app;
//	GRANT INSERT, SELECT, UPDATE ON audit_denial_windows TO gateway_app;
//	GRANT EXECUTE ON FUNCTION audit_purge_before(timestamptz) TO gateway_platform;
//
// The retention period and its bounds are those of audit.Retention and
// audit.Purge. The store applies the cutoff it is given. Migration 0028 makes
// the function itself refuse a cutoff younger than 30 days (SQLSTATE 22023,
// reported by DeleteBefore as audit.ErrInvalidRetention) whoever calls it; the
// periodic job is cmd/audit-purge.
//
// # Errors
//
// audit.ErrInvalidEntry, ErrInvalidQuery and ErrDuplicate are returned as
// such. Every other error is a storage failure: the callers fail closed
// (Logger returns ErrUnavailable, Reader refuses). Errors built here never
// quote a stored value.
//
// # Tests
//
// The tests start an ephemeral PostgreSQL container (default image
// postgres:18-alpine, override with POSTGRES_IMAGE) on 127.0.0.1 with a random
// port, name and password, no volume and a tmpfs data directory, create one
// database per test and remove the container at the end. No existing database
// is used. Without Docker the tests skip; set AUDIT_PG_REQUIRED=1 (CI) to fail
// instead.
//
// # Limits
//
//   - The guards of the table (append only, purge only through the function)
//     stop mistakes and ad hoc statements; a role that owns the table or is a
//     superuser can still disable them. Run the gateway with a role that has
//     the two grants above only.
//   - The journal keeps no foreign key to accounts or tenants: an event
//     outlives both until the retention purge.
//   - Time comes from the writer's clock, not the database's. A replica with a
//     skewed clock writes events out of order with the others.
//   - Rolling the migration back drops the journal with its rows.
package pgstore
