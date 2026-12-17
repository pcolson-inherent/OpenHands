package audit

import (
	"context"
	"fmt"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// DeniedError is a refusal with the closed reason code that explains it, for
// the journal. It matches ErrForbidden. Callers never show it to the requester.
type DeniedError struct{ Reason access.Reason }

func (e *DeniedError) Error() string { return "audit: forbidden: " + string(e.Reason) }

// Is makes errors.Is(err, ErrForbidden) true.
func (e *DeniedError) Is(target error) bool { return target == ErrForbidden }

// MembershipAuthorizer is the default read policy: the actor must be an owner
// or an admin of the very tenant whose journal is read, according to the
// current membership. Members and readers never read the journal. Reading does
// not depend on kagent, and stays possible on an archived tenant so that its
// history remains auditable.
//
// It is a stand-in for the access layer of issue #12, which can replace it
// behind Authorizer without touching Reader.
type MembershipAuthorizer struct{ src MembershipSource }

// NewMembershipAuthorizer returns the default policy over src.
func NewMembershipAuthorizer(src MembershipSource) *MembershipAuthorizer {
	return &MembershipAuthorizer{src: src}
}

// AuthorizeRead implements Authorizer.
func (a *MembershipAuthorizer) AuthorizeRead(ctx context.Context, actor access.UserID, t tenant.ID) error {
	if actor.String() == "" {
		return &DeniedError{Reason: access.ReasonInvalidActor}
	}
	if t.String() == "" {
		return &DeniedError{Reason: access.ReasonInvalidTenant}
	}
	m, err := a.src.Membership(ctx, t, actor)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return CheckReadMembership(actor, t, m)
}

// CheckReadMembership also serves callers reading the tenant and membership in one snapshot.
func CheckReadMembership(actor access.UserID, t tenant.ID, m *access.Membership) error {
	switch {
	case m == nil:
		return &DeniedError{Reason: access.ReasonNotMember}
	case m.TenantID != t || m.UserID != actor || !roleKnown(m.Role):
		return &DeniedError{Reason: access.ReasonMembershipMismatch}
	case m.Role != access.RoleOwner && m.Role != access.RoleAdmin:
		return &DeniedError{Reason: access.ReasonRoleNotPermitted}
	}
	return nil
}
