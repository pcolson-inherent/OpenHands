package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Store is a groupsync.Store backed by PostgreSQL.
type Store struct{ db *sql.DB }

var _ groupsync.Store = (*Store)(nil)

// New returns a Store using db. The schema of 0011_group_sync must already be
// applied. The caller owns db and closes it.
func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("pgstore: nil database")
	}
	return &Store{db: db}, nil
}

// InTx implements groupsync.Store.
func (s *Store) InTx(ctx context.Context, fn func(groupsync.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return retryable(err)
	}
	defer tx.Rollback() // Also releases the connection if the callback panics.
	if err := fn(&pgTx{tx: tx}); err != nil {
		return retryable(err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return retryable(err)
	}
	return nil
}

// retryable marks a serialization failure or deadlock as groupsync.ErrRetry
// and keeps the driver cause reachable through errors.Unwrap.
func retryable(err error) error {
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		switch state.SQLState() {
		case "40001", "40P01": // serialization_failure, deadlock_detected
			return fmt.Errorf("%w: %w", groupsync.ErrRetry, err)
		}
	}
	return err
}

type pgTx struct{ tx *sql.Tx }

// ResolveUser implements groupsync.Tx.
func (t *pgTx) ResolveUser(ctx context.Context, issuer, subject string) (access.UserID, error) {
	if err := ctx.Err(); err != nil {
		return access.UserID{}, err
	}
	var raw string
	err := t.tx.QueryRowContext(ctx,
		`SELECT user_id::text FROM external_references WHERE issuer = $1 AND subject = $2`,
		issuer, subject).Scan(&raw)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return access.UserID{}, groupsync.ErrAccountNotFound
	case err != nil:
		return access.UserID{}, fmt.Errorf("pgstore: resolve user: %w", err)
	}
	id, err := access.ParseUserID(raw)
	if err != nil {
		return access.UserID{}, fmt.Errorf("pgstore: stored user id: %w", err)
	}
	return id, nil
}

// ReplaceSyncedMemberships implements groupsync.Tx.
func (t *pgTx) ReplaceSyncedMemberships(ctx context.Context, userID access.UserID, grants []groupsync.Grant) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	rawUserID := userID.String()
	if _, err := access.ParseUserID(rawUserID); err != nil {
		return groupsync.ErrAccountNotFound
	}

	desired := make(map[string]groupsync.Grant, len(grants))
	for _, g := range grants {
		if err := groupsync.ValidateGrant(g); err != nil {
			return err
		}
		key := g.TenantID.String()
		if _, duplicate := desired[key]; duplicate {
			return fmt.Errorf("%w: duplicate tenant", groupsync.ErrInvalidGrant)
		}
		desired[key] = g
	}

	// Serialize replacements for one account so concurrent transactions cannot
	// interleave delete/insert and leave a mixture of grants or unique
	// conflicts. FOR UPDATE also reports an unknown account as not found.
	var locked string
	err := t.tx.QueryRowContext(ctx,
		`SELECT id::text FROM users WHERE id = $1::uuid FOR UPDATE`,
		rawUserID).Scan(&locked)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return groupsync.ErrAccountNotFound
	case err != nil:
		return fmt.Errorf("pgstore: lock user: %w", err)
	}

	// Validate every target before deleting anything so a refused call leaves
	// the previous synchronized set intact.
	for _, g := range grants {
		var kind string
		err := t.tx.QueryRowContext(ctx,
			`SELECT kind FROM tenants WHERE id = $1::uuid`,
			g.TenantID.String()).Scan(&kind)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return groupsync.ErrInvalidTarget
		case err != nil:
			return fmt.Errorf("pgstore: check target tenant: %w", err)
		case kind != string(access.KindGroup):
			return groupsync.ErrInvalidTarget
		}
	}

	if _, err := t.tx.ExecContext(ctx,
		`DELETE FROM synced_memberships WHERE user_id = $1::uuid`,
		rawUserID); err != nil {
		return fmt.Errorf("pgstore: delete synchronized memberships: %w", err)
	}

	for _, g := range grants {
		expires := g.ExpiresAt.UTC().Truncate(time.Microsecond)
		if _, err := t.tx.ExecContext(ctx, `
			INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
			VALUES ($1::uuid, $2::uuid, $3, $4::timestamptz)
			ON CONFLICT (tenant_id, user_id) DO UPDATE
			   SET role = EXCLUDED.role, expires_at = EXCLUDED.expires_at`,
			g.TenantID.String(), rawUserID, string(g.Role), expires); err != nil {
			return fmt.Errorf("pgstore: upsert synchronized membership: %w", err)
		}
	}
	return nil
}

// ListMemberships implements groupsync.Tx. It includes expired synchronized
// rows, which remain inactive until the next replacement or a future cleanup.
func (t *pgTx) ListMemberships(ctx context.Context, userID access.UserID) ([]groupsync.Membership, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rawUserID := userID.String()
	if _, err := access.ParseUserID(rawUserID); err != nil {
		return nil, groupsync.ErrAccountNotFound
	}

	var exists int
	err := t.tx.QueryRowContext(ctx,
		`SELECT 1 FROM users WHERE id = $1::uuid`, rawUserID).Scan(&exists)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, groupsync.ErrAccountNotFound
	case err != nil:
		return nil, fmt.Errorf("pgstore: check user: %w", err)
	}

	out := make([]groupsync.Membership, 0)
	if err := t.listManual(ctx, rawUserID, userID, &out); err != nil {
		return nil, err
	}
	if err := t.listSynced(ctx, rawUserID, userID, &out); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		ti, tj := out[i].TenantID.String(), out[j].TenantID.String()
		if ti != tj {
			return ti < tj
		}
		return out[i].Source < out[j].Source
	})
	return out, nil
}

func (t *pgTx) listManual(ctx context.Context, rawUserID string, userID access.UserID, out *[]groupsync.Membership) error {
	rows, err := t.tx.QueryContext(ctx,
		`SELECT tenant_id::text, role FROM memberships WHERE user_id = $1::uuid`,
		rawUserID)
	if err != nil {
		return fmt.Errorf("pgstore: list manual memberships: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var rawTenant, rawRole string
		if err := rows.Scan(&rawTenant, &rawRole); err != nil {
			return fmt.Errorf("pgstore: scan manual membership: %w", err)
		}
		tenantID, err := tenant.Parse(rawTenant)
		if err != nil {
			return fmt.Errorf("pgstore: stored tenant id: %w", err)
		}
		*out = append(*out, groupsync.Membership{
			TenantID: tenantID,
			UserID:   userID,
			Role:     access.Role(rawRole),
			Source:   groupsync.SourceManual,
		})
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("pgstore: list manual memberships: %w", err)
	}
	return nil
}

func (t *pgTx) listSynced(ctx context.Context, rawUserID string, userID access.UserID, out *[]groupsync.Membership) error {
	rows, err := t.tx.QueryContext(ctx,
		`SELECT tenant_id::text, role, expires_at FROM synced_memberships WHERE user_id = $1::uuid`,
		rawUserID)
	if err != nil {
		return fmt.Errorf("pgstore: list synchronized memberships: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			rawTenant, rawRole string
			expires            time.Time
		)
		if err := rows.Scan(&rawTenant, &rawRole, &expires); err != nil {
			return fmt.Errorf("pgstore: scan synchronized membership: %w", err)
		}
		tenantID, err := tenant.Parse(rawTenant)
		if err != nil {
			return fmt.Errorf("pgstore: stored tenant id: %w", err)
		}
		*out = append(*out, groupsync.Membership{
			TenantID:  tenantID,
			UserID:    userID,
			Role:      access.Role(rawRole),
			Source:    groupsync.SourceSynced,
			ExpiresAt: expires.UTC(),
		})
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("pgstore: list synchronized memberships: %w", err)
	}
	return nil
}
