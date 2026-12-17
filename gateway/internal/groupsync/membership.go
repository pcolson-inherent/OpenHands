package groupsync

import (
	"fmt"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Source distinguishes how a membership was created. Manual memberships are
// managed by administrators (#10) and never expire; synchronized memberships
// are derived from verified groups, always expire and never carry owner.
type Source string

const (
	// SourceManual is a membership created outside group synchronization.
	SourceManual Source = "manual"
	// SourceSynced is a membership reconciled from verified group claims.
	SourceSynced Source = "synced"
)

// CanSyncRole reports whether synchronization may grant or renew a role.
// Owner is deliberately excluded: ownership is only transferred manually.
func CanSyncRole(r access.Role) bool {
	switch r {
	case access.RoleAdmin, access.RoleMember, access.RoleReader:
		return true
	}
	return false
}

func validRole(r access.Role) bool {
	switch r {
	case access.RoleOwner, access.RoleAdmin, access.RoleMember, access.RoleReader:
		return true
	}
	return false
}

func roleRank(r access.Role) int {
	switch r {
	case access.RoleOwner:
		return 4
	case access.RoleAdmin:
		return 3
	case access.RoleMember:
		return 2
	case access.RoleReader:
		return 1
	}
	return 0
}

// Grant is one desired synchronized membership computed by the engine. The
// storage replaces the user's synchronized set with the grants atomically;
// manual memberships stay untouched.
type Grant struct {
	TenantID  tenant.ID
	Role      access.Role
	ExpiresAt time.Time
}

// ValidateGrant checks the invariants every storage adapter must enforce:
// a canonical tenant, a non-owner sync role and a non-zero expiry. It wraps
// ErrInvalidGrant on failure.
func ValidateGrant(g Grant) error {
	if _, err := tenant.Parse(g.TenantID.String()); err != nil {
		return fmt.Errorf("%w: tenant is not a canonical UUID", ErrInvalidGrant)
	}
	if !CanSyncRole(g.Role) {
		return fmt.Errorf("%w: role is not allowed for synchronization", ErrInvalidGrant)
	}
	if g.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: expiry is required", ErrInvalidGrant)
	}
	return nil
}

// Membership is a stored row, manual or synchronized. ExpiresAt is meaningful
// only for SourceSynced; a manual membership is persistent.
type Membership struct {
	TenantID  tenant.ID
	UserID    access.UserID
	Role      access.Role
	Source    Source
	ExpiresAt time.Time
}

// ActiveAt reports whether this row grants access at now. Fail closed:
// malformed identifiers, unknown sources or roles, and a synchronized row with
// owner role or no future expiry are inactive. The expiry boundary is strict:
// a synchronized membership is inactive at now == ExpiresAt.
func (m Membership) ActiveAt(now time.Time) bool {
	if _, err := tenant.Parse(m.TenantID.String()); err != nil {
		return false
	}
	if _, err := access.ParseUserID(m.UserID.String()); err != nil {
		return false
	}
	switch m.Source {
	case SourceManual:
		return validRole(m.Role)
	case SourceSynced:
		return CanSyncRole(m.Role) && !m.ExpiresAt.IsZero() && now.Before(m.ExpiresAt)
	default:
		return false
	}
}

// ResolveMembership builds the single access.Membership the decision core (#9)
// consumes for a tenant and user at now. Only active rows matching both
// tenant and user count; the strongest role wins. Expired synchronized rows
// and any synchronized owner row are ignored, so manual memberships remain
// effective after a synchronized grant expires or is revoked.
func ResolveMembership(memberships []Membership, tenantID tenant.ID, userID access.UserID, now time.Time) (access.Membership, bool) {
	var best access.Membership
	bestRank := 0
	found := false
	for _, m := range memberships {
		if m.TenantID != tenantID || m.UserID != userID || !m.ActiveAt(now) {
			continue
		}
		rank := roleRank(m.Role)
		if rank > bestRank {
			best = access.Membership{TenantID: m.TenantID, UserID: m.UserID, Role: m.Role}
			bestRank = rank
			found = true
		}
	}
	return best, found
}
