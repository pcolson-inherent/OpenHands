package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// RowQuerier is what MembershipSource needs to read: *sql.DB, *sql.Tx and
// *sql.Conn all provide it.
type RowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// MembershipSource is an audit.MembershipSource over the memberships table of
// migration 0001. It reads the authoritative row at every call and keeps
// nothing, so a change of role or a removal applies to the very next read.
// Over a *sql.Tx it sees the caller's own uncommitted change.
type MembershipSource struct{ q RowQuerier }

var _ audit.MembershipSource = (*MembershipSource)(nil)

// NewMembershipSource returns a source reading through q.
func NewMembershipSource(q RowQuerier) (*MembershipSource, error) {
	if q == nil {
		return nil, errors.New("pgstore: nil querier")
	}
	return &MembershipSource{q: q}, nil
}

// Membership implements audit.MembershipSource. It returns nil, nil when the
// actor has no membership in t, and an error when the answer cannot be
// established (database failure, unknown role): the caller must then refuse.
func (m *MembershipSource) Membership(ctx context.Context, t tenant.ID, actor access.UserID) (*access.Membership, error) {
	if t.String() == "" || actor.String() == "" {
		return nil, errors.New("pgstore: membership needs a tenant and an account")
	}
	var role string
	err := m.q.QueryRowContext(ctx,
		`SELECT role FROM memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		t.String(), actor.String()).Scan(&role)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("pgstore: membership: %w", err)
	case !roleKnown(access.Role(role)):
		return nil, errors.New("pgstore: membership has an unknown role")
	}
	return &access.Membership{TenantID: t, UserID: actor, Role: access.Role(role)}, nil
}

func roleKnown(r access.Role) bool {
	switch r {
	case access.RoleOwner, access.RoleAdmin, access.RoleMember, access.RoleReader:
		return true
	}
	return false
}
