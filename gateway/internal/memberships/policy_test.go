package memberships

import (
	"context"
	"errors"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
)

// Under the personal policy the deployment has no groups: the membership
// service is closed before it reads or writes anything, even if a group row
// exists (left by an earlier "groups" or "both" deployment).
func TestPersonalPolicyIsClosed(t *testing.T) {
	ctx := context.Background()
	svc, f := newServiceWithPolicy(t, active, provision.PolicyPersonal)

	owner, personal := f.user()
	member, _ := f.user()
	candidate, _ := f.user()
	g := f.realGroup(owner)
	f.member(g, member, access.RoleMember)

	closed := func(name string, err error) {
		t.Helper()
		if reasonOf(t, err) != ReasonGroupsDisabled {
			t.Fatalf("%s: want the groups-disabled refusal, got %v", name, err)
		}
	}
	_, err := svc.Add(ctx, owner, g, candidate, access.RoleReader)
	closed("add", err)
	_, err = svc.ChangeRole(ctx, owner, g, member, access.RoleReader)
	closed("change role", err)
	closed("remove", svc.Remove(ctx, owner, g, member))
	closed("leave", svc.Leave(ctx, member, g))
	closed("transfer", svc.TransferOwnership(ctx, owner, g, member))
	// The personal tenant is not a group either.
	closed("leave personal", svc.Leave(ctx, owner, personal))

	if f.members(g) != 2 || f.roleOf(g, member) != access.RoleMember || f.roleOf(g, candidate) != "" {
		t.Fatal("a closed policy must write nothing")
	}
}

func TestPersonalPolicyRefusesBeforeTouchingTheDatabase(t *testing.T) {
	svc, f := newServiceWithPolicy(t, active, provision.PolicyPersonal)
	owner, _ := f.user()
	g := f.group(owner)
	_ = svc.db.Close() // any query would now be an ErrUnavailable

	err := svc.Leave(context.Background(), owner, g)
	if errors.Is(err, ErrUnavailable) || reasonOf(t, err) != ReasonGroupsDisabled {
		t.Fatalf("the closed policy must answer without the database, got %v", err)
	}
}

// Under "groups" accounts have no personal tenant, under "both" they have one:
// in both cases leaving a group removes that membership only.
func TestGroupsAndBothPoliciesOpenGroupMembership(t *testing.T) {
	ctx := context.Background()
	for _, policy := range []provision.Policy{provision.PolicyGroups, provision.PolicyBoth} {
		t.Run(string(policy), func(t *testing.T) {
			svc, f := newServiceWithPolicy(t, active, policy)
			owner, ownerPersonal := f.user()
			member, memberPersonal := f.user()
			candidate, _ := f.user()
			g := f.realGroup(owner)

			if policy == provision.PolicyGroups {
				// No personal tenant is provisioned under this policy.
				f.exec(`DELETE FROM tenants WHERE id = ANY($1::uuid[])`, "{"+ownerPersonal.String()+","+memberPersonal.String()+"}")
			}

			if _, err := svc.Add(ctx, owner, g, member, access.RoleMember); err != nil {
				t.Fatalf("add: %v", err)
			}
			if _, err := svc.Add(ctx, owner, g, candidate, access.RoleReader); err != nil {
				t.Fatalf("add: %v", err)
			}
			if _, err := svc.ChangeRole(ctx, owner, g, member, access.RoleAdmin); err != nil {
				t.Fatalf("change role: %v", err)
			}
			if err := svc.Remove(ctx, member, g, candidate); err != nil {
				t.Fatalf("remove: %v", err)
			}
			if err := svc.TransferOwnership(ctx, owner, g, member); err != nil {
				t.Fatalf("transfer: %v", err)
			}
			if err := svc.Leave(ctx, owner, g); err != nil {
				t.Fatalf("leave: %v", err)
			}
			if f.roleOf(g, member) != access.RoleOwner || f.owners(g) != 1 || f.members(g) != 1 {
				t.Fatal("the group must end with the heir as its only owner")
			}
			var users int
			if err := f.db.QueryRow(`SELECT count(*) FROM users`).Scan(&users); err != nil || users != 3 {
				t.Fatalf("accounts must be intact: %d %v", users, err)
			}
			if policy == provision.PolicyBoth && f.roleOf(ownerPersonal, owner) != access.RoleOwner {
				t.Fatal("leaving a group must preserve the personal tenant")
			}
		})
	}
}

// A personal tenant left behind by an earlier "both" deployment stays out of
// reach of the membership service under "groups".
func TestGroupsPolicyDoesNotExposeAStalePersonalTenant(t *testing.T) {
	ctx := context.Background()
	svc, f := newServiceWithPolicy(t, active, provision.PolicyGroups)
	owner, personal := f.user()
	other, _ := f.user()

	if _, err := svc.Add(ctx, owner, personal, other, access.RoleReader); err == nil {
		t.Fatal("nobody joins a personal tenant")
	}
	if err := svc.Leave(ctx, owner, personal); err == nil {
		t.Fatal("a personal tenant cannot be left")
	}
	if f.members(personal) != 1 || f.roleOf(personal, owner) != access.RoleOwner {
		t.Fatal("the personal tenant must be untouched")
	}
}
