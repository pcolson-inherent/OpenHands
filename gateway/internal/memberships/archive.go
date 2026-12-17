package memberships

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// DBTX is the part of *sql.Tx an ArchiveGuard may use.
type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// ArchiveGuard tells whether a group is archived. It is mandatory: NewService
// refuses a nil guard so that no change can reach an archived group by
// omission. PostgresArchiveGuard is the production guard; FailClosedArchive
// and ArchiveGuardFunc exist for callers that cannot or must not answer.
//
// Contract:
//   - Archived is called inside the membership transaction, after the tenant
//     row is locked, and must read through q (never through another
//     connection) so that an archive that commits concurrently is either seen
//     or waits for this transaction.
//   - Any doubt is an error: a read failure, a tenant it cannot classify, a
//     state it does not understand. The operation is then refused with
//     ErrUnavailable and nothing is written. Returning (false, nil) asserts
//     that the group is active, so it must never be a default.
type ArchiveGuard interface {
	Archived(ctx context.Context, q DBTX, id tenant.ID) (bool, error)
}

// ArchiveGuardFunc adapts a function to ArchiveGuard.
type ArchiveGuardFunc func(ctx context.Context, q DBTX, id tenant.ID) (bool, error)

// Archived implements ArchiveGuard.
func (f ArchiveGuardFunc) Archived(ctx context.Context, q DBTX, id tenant.ID) (bool, error) {
	return f(ctx, q, id)
}

// ErrArchiveUnknown is returned by FailClosedArchive.
var ErrArchiveUnknown = errors.New("memberships: archive state is not wired")

// FailClosedArchive is the placeholder until #8 is integrated: it never
// answers, so every operation is refused with ErrUnavailable. It is not a
// default: NewService rejects a nil guard.
var FailClosedArchive ArchiveGuard = ArchiveGuardFunc(
	func(context.Context, DBTX, tenant.ID) (bool, error) { return false, ErrArchiveUnknown })

type postgresArchive struct{}

// PostgresArchiveGuard reads the archive state of the group lifecycle (#8, migration
// 0002_groups): tenants.archived_at IS NOT NULL. It reads through the
// transaction it is given, after Service locked the tenant row, so an archive
// that commits concurrently is either already visible or waits for the
// membership transaction (groups/pgstore archives under the same row lock).
//
// It fails closed: a tenant it cannot find, a column that does not exist
// (migration 0002 missing) or any other failure is an error, never "active".
func PostgresArchiveGuard() ArchiveGuard { return postgresArchive{} }

func (postgresArchive) Archived(ctx context.Context, q DBTX, id tenant.ID) (bool, error) {
	var archived bool
	err := q.QueryRowContext(ctx,
		`SELECT archived_at IS NOT NULL FROM tenants WHERE id = $1::uuid`, id.String()).Scan(&archived)
	if err != nil {
		return false, err
	}
	return archived, nil
}
