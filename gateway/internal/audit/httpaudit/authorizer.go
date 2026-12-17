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
// Order: policy, then the tenant row (it must exist, be a group and not be
// archived), then the membership through audit.MembershipAuthorizer. Each
// refusal carries the closed reason the journal records; the HTTP layer
// answers the same 403 for all of them.
type authorizer struct {
	db      *sql.DB
	groups  bool
	members audit.Authorizer
}

var _ audit.Authorizer = (*authorizer)(nil)

// AuthorizeRead implements audit.Authorizer.
func (a *authorizer) AuthorizeRead(ctx context.Context, actor access.UserID, t tenant.ID) error {
	if !a.groups {
		return &audit.DeniedError{Reason: access.ReasonPersonalUnsupported}
	}
	var kind string
	var archived bool
	err := a.db.QueryRowContext(ctx,
		`SELECT kind, archived_at IS NOT NULL FROM tenants WHERE id = $1::uuid`, t.String()).Scan(&kind, &archived)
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
	return a.members.AuthorizeRead(ctx, actor, t)
}
