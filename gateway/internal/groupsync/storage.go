package groupsync

import (
	"context"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
)

// Store is the narrow transactional persistence port. This package contains no
// SQL, no schema and no route; an adapter owns the transaction and must pass
// groupsynctest.RunStoreContract before it is wired to the engine.
type Store interface {
	// InTx runs fn in one transaction. The transaction commits only if fn
	// returns nil; any error rolls back every write made through tx, including
	// a ReplaceSyncedMemberships that already mutated state before a later
	// error. A conflict that may be retried from scratch is reported as
	// ErrRetry; fn may run more than once and must not have side effects
	// outside tx. Context cancellation must not commit.
	InTx(ctx context.Context, fn func(tx Tx) error) error
}

// Tx is the set of atomic operations reconciliation needs.
type Tx interface {
	// ResolveUser returns the account id keyed by the exact pair (issuer,
	// subject), compared byte for byte. It never matches by email or name and
	// returns ErrAccountNotFound when no account exists.
	ResolveUser(ctx context.Context, issuer, subject string) (access.UserID, error)

	// ReplaceSyncedMemberships atomically replaces the complete synchronized
	// membership set of userID with grants:
	//
	//   - existing synchronized rows not present in grants are removed;
	//   - each grant upserts one synchronized row for its tenant (idempotent,
	//     no duplicate rows);
	//   - SourceManual rows are never modified or deleted, including a manual
	//     row for the same tenant and user;
	//   - validation happens before any observable change: an unknown or
	//     invalid user yields ErrAccountNotFound, a non-canonical tenant, owner
	//     or unknown role, zero expiry or duplicate tenant yields
	//     ErrInvalidGrant, and a missing or personal target tenant yields
	//     ErrInvalidTarget. A failed call leaves the previous state intact.
	ReplaceSyncedMemberships(ctx context.Context, userID access.UserID, grants []Grant) error

	// ListMemberships returns every manual and synchronized row for userID
	// (including expired rows), sorted deterministically by tenant id then
	// source. It returns ErrAccountNotFound for an unknown account.
	ListMemberships(ctx context.Context, userID access.UserID) ([]Membership, error)
}
