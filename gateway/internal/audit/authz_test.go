package audit_test

import (
	"context"
	"errors"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

func TestMembershipAuthorizerByRole(t *testing.T) {
	cases := []struct {
		role   access.Role
		reason access.Reason
	}{
		{access.RoleOwner, ""},
		{access.RoleAdmin, ""},
		{access.RoleMember, access.ReasonRoleNotPermitted},
		{access.RoleReader, access.ReasonRoleNotPermitted},
		{"", access.ReasonNotMember},
		{"superuser", access.ReasonMembershipMismatch},
	}
	for _, c := range cases {
		t.Run(string(c.role), func(t *testing.T) {
			f := newFx(t)
			if c.role != "" {
				f.members.set(f.tA, f.alice, c.role)
			}
			a := audit.NewMembershipAuthorizer(f.members)

			err := a.AuthorizeRead(context.Background(), f.alice, f.tA)

			if c.reason == "" {
				if err != nil {
					t.Fatalf("role %q refused: %v", c.role, err)
				}
				return
			}
			is(t, err, audit.ErrForbidden)
			var d *audit.DeniedError
			if !errors.As(err, &d) || d.Reason != c.reason {
				t.Fatalf("err = %#v, want reason %q", err, c.reason)
			}
		})
	}
}

type sourceFunc func() (*access.Membership, error)

func (s sourceFunc) Membership(context.Context, tenant.ID, access.UserID) (*access.Membership, error) {
	return s()
}

func TestMembershipAuthorizerRefusesAMembershipOfSomeoneElse(t *testing.T) {
	f := newFx(t)
	a := audit.NewMembershipAuthorizer(sourceFunc(func() (*access.Membership, error) {
		return &access.Membership{TenantID: f.tA, UserID: f.bob, Role: access.RoleOwner}, nil
	}))

	err := a.AuthorizeRead(context.Background(), f.alice, f.tA)

	is(t, err, audit.ErrForbidden)
}
