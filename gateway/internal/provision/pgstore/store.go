// Package pgstore implements provision.Store on the PostgreSQL schema of #4
// (users, external_references, tenants, memberships) with database/sql.
//
// It has no driver dependency: the caller opens the *sql.DB (pgx v5 through
// github.com/jackc/pgx/v5/stdlib in the gateway) and owns its pool and
// lifetime. Concurrent logins use separate pooled connections.
//
// # How the invariants hold under concurrency
//
// Nothing relies on application locks or on a read followed by a write. The
// unique keys of the schema decide the winner and the loser adopts the
// winner's rows:
//
//   - account: a user row and its external reference are inserted in this
//     order. If the reference conflicts on (issuer, subject), the statement
//     waits for the competing transaction, does nothing, and this transaction
//     deletes the user row it just added before reading the winner's id. The
//     loser therefore never commits an account without a reference, and the
//     deferred triggers of #4 would refuse it if it tried.
//   - personal tenant: the tenant row is inserted on conflict of the partial
//     unique index of its owner. Only the transaction that inserted the tenant
//     adds the owner membership, so the personal tenant always has exactly its
//     owner as member. The schema refuses any other member.
//
// Transactions run at READ COMMITTED, where a conflicting insert waits for the
// competing transaction and then sees its committed rows. Serialization
// failures and deadlocks (SQLSTATE 40001, 40P01) are reported as
// provision.ErrRetry; any other database error is returned unchanged and the
// caller (provision.Provisioner) hides its text from clients.
//
// The store keeps no email, name or group: it receives none.
//
// # Dependencies to add to gateway/go.mod at integration
//
// Only the tests import the driver (github.com/jackc/pgx/v5/stdlib); the
// gateway binary needs it too when it opens the database. Versions verified
// with go mod tidy on the gateway module (go 1.26.0):
//
//	github.com/jackc/pgx/v5 v5.13.0
//	github.com/jackc/pgpassfile v1.0.0 // indirect
//	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
//	github.com/jackc/puddle/v2 v2.2.3 // indirect
//	golang.org/x/sync v0.22.0 // indirect
//	golang.org/x/text v0.41.0 // indirect
//
// # Tests
//
// store_test.go starts an ephemeral PostgreSQL container (default image
// postgres:18-alpine, override with POSTGRES_IMAGE) on 127.0.0.1 with a random
// port and password, applies gateway/migrations/sql/0001_identity_tenancy.up.sql
// to a fresh database per test and removes the container at the end. No
// existing database is used. Without Docker the tests skip; set
// PROVISION_PG_REQUIRED=1 (CI) to fail instead.
package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Store is a provision.Store backed by PostgreSQL.
type Store struct{ db *sql.DB }

var _ provision.Store = (*Store)(nil)

// New returns a Store using db. The schema of #4 must already be applied.
func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("pgstore: nil database")
	}
	return &Store{db: db}, nil
}

// InTx implements provision.Store.
func (s *Store) InTx(ctx context.Context, fn func(provision.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return retryable(err)
	}
	if err := fn(&pgTx{tx: tx}); err != nil {
		_ = tx.Rollback()
		return retryable(err)
	}
	if err := tx.Commit(); err != nil {
		return retryable(err)
	}
	return nil
}

// retryable marks a lost conflict as provision.ErrRetry and keeps the cause
// reachable with errors.Unwrap / errors.As.
func retryable(err error) error {
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		switch state.SQLState() {
		case "40001", "40P01": // serialization_failure, deadlock_detected
			return fmt.Errorf("%w: %w", provision.ErrRetry, err)
		}
	}
	return err
}

type pgTx struct{ tx *sql.Tx }

// UpsertAccount implements provision.Tx.
func (t *pgTx) UpsertAccount(ctx context.Context, a provision.AccountUpsert) (provision.AccountID, error) {
	candidate, err := canonical(string(a.CandidateID))
	if err != nil {
		return "", fmt.Errorf("pgstore: candidate account id: %w", err)
	}

	// Common case: the account exists. No row is written.
	if id, found, err := t.accountOf(ctx, a.Issuer, a.Subject); err != nil || found {
		return provision.AccountID(id), err
	}

	if _, err := t.tx.ExecContext(ctx, `INSERT INTO users (id) VALUES ($1::uuid)`, candidate); err != nil {
		return "", err
	}
	res, err := t.tx.ExecContext(ctx, `
		INSERT INTO external_references (user_id, issuer, subject)
		VALUES ($1::uuid, $2, $3)
		ON CONFLICT (issuer, subject) DO NOTHING`, candidate, a.Issuer, a.Subject)
	if err != nil {
		return "", err
	}
	if n, err := res.RowsAffected(); err != nil {
		return "", err
	} else if n == 1 {
		return provision.AccountID(candidate), nil
	}

	// Lost the race: a concurrent login committed this identity first. Drop the
	// user row added above so that no account without a reference remains, and
	// adopt the winner.
	if _, err := t.tx.ExecContext(ctx, `DELETE FROM users WHERE id = $1::uuid`, candidate); err != nil {
		return "", err
	}
	id, found, err := t.accountOf(ctx, a.Issuer, a.Subject)
	if err != nil {
		return "", err
	}
	if !found {
		return "", errors.New("pgstore: account vanished after an insert conflict")
	}
	return provision.AccountID(id), nil
}

func (t *pgTx) accountOf(ctx context.Context, issuer, subject string) (id string, found bool, err error) {
	err = t.tx.QueryRowContext(ctx,
		`SELECT user_id::text FROM external_references WHERE issuer = $1 AND subject = $2`,
		issuer, subject).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", false, nil
	case err != nil:
		return "", false, err
	}
	return id, true, nil
}

// EnsurePersonalTenant implements provision.Tx.
func (t *pgTx) EnsurePersonalTenant(ctx context.Context, owner provision.AccountID, candidate tenant.ID) (tenant.ID, error) {
	ownerID, err := canonical(string(owner))
	if err != nil {
		return tenant.ID{}, fmt.Errorf("pgstore: owner account id: %w", err)
	}
	if candidate == (tenant.ID{}) {
		return tenant.ID{}, errors.New("pgstore: empty candidate tenant id")
	}

	if id, found, err := t.personalTenantOf(ctx, ownerID); err != nil || found {
		return id, err
	}

	res, err := t.tx.ExecContext(ctx, `
		INSERT INTO tenants (id, kind, personal_owner_user_id)
		VALUES ($1::uuid, 'personal', $2::uuid)
		ON CONFLICT (personal_owner_user_id) WHERE kind = 'personal' DO NOTHING`,
		candidate.String(), ownerID)
	if err != nil {
		return tenant.ID{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return tenant.ID{}, err
	} else if n == 1 {
		// Only the transaction that created the tenant adds its owner member.
		if _, err := t.tx.ExecContext(ctx,
			`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')`,
			candidate.String(), ownerID); err != nil {
			return tenant.ID{}, err
		}
		return candidate, nil
	}

	id, found, err := t.personalTenantOf(ctx, ownerID)
	if err != nil {
		return tenant.ID{}, err
	}
	if !found {
		return tenant.ID{}, errors.New("pgstore: personal tenant vanished after an insert conflict")
	}
	return id, nil
}

func (t *pgTx) personalTenantOf(ctx context.Context, owner string) (id tenant.ID, found bool, err error) {
	var s string
	err = t.tx.QueryRowContext(ctx,
		`SELECT id::text FROM tenants WHERE kind = 'personal' AND personal_owner_user_id = $1::uuid`,
		owner).Scan(&s)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return tenant.ID{}, false, nil
	case err != nil:
		return tenant.ID{}, false, err
	}
	id, err = tenant.Parse(s)
	return id, err == nil, err
}

// canonical accepts only the canonical lowercase UUID form, like tenant.Parse,
// so that a malformed id never reaches the database.
func canonical(s string) (string, error) {
	id, err := tenant.Parse(s)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}
