package httpaudit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// authorizer is the audit.Authorizer of the route. It refuses by default: only
// an owner or an admin of an active group tenant, under a policy that exposes
// groups, passes. Every call reads the database again.
//
// Order: policy, then tenant state and membership from the same SQL snapshot. Each
// refusal carries the closed reason the journal records; the HTTP layer
// answers the same 403 for all of them.
type authorizer struct {
	db     *sql.DB
	groups bool
	sync   bool
}

var _ audit.Authorizer = (*authorizer)(nil)

// AuthorizeRead implements audit.Authorizer.
func (a *authorizer) AuthorizeRead(ctx context.Context, actor access.UserID, t tenant.ID) error {
	if !a.groups {
		return &audit.DeniedError{Reason: access.ReasonPersonalUnsupported}
	}
	var kind string
	var archived bool
	var role sql.NullString
	const base = `SELECT t.kind,t.archived_at IS NOT NULL,m.role FROM tenants t LEFT JOIN `
	const join = ` m ON m.tenant_id=t.id AND m.user_id=$2::uuid WHERE t.id=$1::uuid`
	query := base + "memberships" + join
	if a.sync {
		query = base + "effective_memberships" + join
	}
	err := a.db.QueryRowContext(ctx, query, t.String(), actor.String()).Scan(&kind, &archived, &role)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return &audit.DeniedError{Reason: access.ReasonInvalidTenant}
	case err != nil:
		return fmt.Errorf("%w: tenant state: %w", audit.ErrUnavailable, err)
	}
	switch access.TenantKind(kind) {
	case access.KindGroup:
	case access.KindPersonal:
		return &audit.DeniedError{Reason: access.ReasonPersonalPrivate}
	default:
		return fmt.Errorf("%w: unknown tenant kind", audit.ErrUnavailable)
	}
	if archived {
		return &audit.DeniedError{Reason: access.ReasonTenantArchived}
	}
	var m *access.Membership
	if role.Valid {
		m = &access.Membership{TenantID: t, UserID: actor, Role: access.Role(role.String)}
	}
	return audit.CheckReadMembership(actor, t, m)
}
