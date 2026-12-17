package tenantscope

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// groupArchived reads the archived state of a group from tenants.archived_at
// (migration 0002, written by the group lifecycle of issue #8) and keeps the
// row under a share lock until the end of the request transaction.
//
// The lock is what makes the check transactional:
//
//   - an archive that has not committed yet holds the row, so the request waits
//     for its outcome and then reads it (READ COMMITTED re-reads the row);
//   - once the request has read "active", an archive cannot commit before the
//     request ends: it waits for the request. A write of the request cannot land
//     in a group archived under its feet.
//
// A share lock does not conflict with other readers, so requests on the same
// group never wait for each other. It does make an archive or a membership
// change of the group wait for the requests in flight, so a request that runs
// long (a catalog call to kagent) must carry a context deadline.
//
// SELECT ... FOR SHARE needs the UPDATE privilege on at least one column of
// tenants. The gateway role already archives groups; nothing more than
// UPDATE (archived_at) is needed for this check.
const groupArchived = `
SELECT archived_at IS NOT NULL
FROM tenants
WHERE id = $1::uuid AND kind = 'group'
FOR SHARE`

// ErrGroupStateUnknown reports a group whose archived state could not be read.
var ErrGroupStateUnknown = errors.New("tenantscope: archived state of the group is unknown")

// GroupArchive is the ArchiveCheck of the deployed schema: it reads
// tenants.archived_at inside the request transaction, under a share lock of the
// row (see groupArchived). A tenant that is not a group, or that does not exist,
// is an error: an unknown state is never read as "active".
func GroupArchive(ctx context.Context, q Querier, t tenant.ID) (bool, error) {
	var archived bool
	switch err := q.QueryRowContext(ctx, groupArchived, t.String()).Scan(&archived); {
	case err == nil:
		return archived, nil
	case errors.Is(err, sql.ErrNoRows):
		return false, ErrGroupStateUnknown
	default:
		return false, err
	}
}
