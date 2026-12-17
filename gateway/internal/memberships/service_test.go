package memberships

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// newService returns a Service under the "both" policy: accounts have a
// personal tenant (as the fixtures create) and groups are open.
func newService(t *testing.T, guard ArchiveGuard) (*Service, fixture) {
	t.Helper()
	return newServiceWithPolicy(t, guard, provision.PolicyBoth)
}

func newServiceWithPolicy(t *testing.T, guard ArchiveGuard, policy provision.Policy) (*Service, fixture) {
	t.Helper()
	db := testDB(t, 20)
	svc, err := NewService(db, guard, policy)
	if err != nil {
		t.Fatal(err)
	}
	return svc, fixture{t: t, db: db}
}

func reasonOf(t *testing.T, err error) access.Reason {
	t.Helper()
	var d *DeniedError
	if !errors.As(err, &d) {
		t.Fatalf("want a *DeniedError, got %v", err)
	}
	return d.Reason
}

func TestNewServiceRequiresItsDependencies(t *testing.T) {
	db := testDB(t, 2)
	if _, err := NewService(db, nil, provision.PolicyBoth); err == nil {
		t.Fatal("a nil archive guard must be refused: the archive check is mandatory")
	}
	if _, err := NewService(nil, active, provision.PolicyBoth); err == nil {
		t.Fatal("a nil database must be refused")
	}
	for _, bad := range []provision.Policy{"", "Personal", "all", "groups "} {
		if _, err := NewService(db, active, bad); err == nil {
			t.Fatalf("policy %q must be refused: there is no default policy", bad)
		}
	}
}

func TestAdd(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()

	owner, _ := f.user()
	admin, _ := f.user()
	member, _ := f.user()
	reader, _ := f.user()
	outsider, _ := f.user()
	candidate, _ := f.user()
	g := f.group(owner)
	f.member(g, admin, access.RoleAdmin)
	f.member(g, member, access.RoleMember)
	f.member(g, reader, access.RoleReader)

	cases := []struct {
		name   string
		actor  access.UserID
		target access.UserID
		role   access.Role
		want   access.Reason // "" means success
	}{
		{"owner adds an admin", owner, candidate, access.RoleAdmin, ""},
		{"admin may not add an admin", admin, outsider, access.RoleAdmin, access.ReasonRoleChangeDenied},
		{"owner may not create an owner", owner, outsider, access.RoleOwner, access.ReasonRoleChangeDenied},
		{"a member cannot add", member, outsider, access.RoleReader, access.ReasonRoleNotPermitted},
		{"a reader cannot add", reader, outsider, access.RoleReader, access.ReasonRoleNotPermitted},
		{"adding an existing member is refused", owner, member, access.RoleReader, access.ReasonRoleChangeDenied},
		{"an outsider cannot add themselves (no self promotion)", outsider, outsider, access.RoleAdmin, access.ReasonNotMember},
		{"a manager cannot add themselves", admin, admin, access.RoleMember, access.ReasonRoleChangeDenied},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := f.members(g)
			m, err := svc.Add(ctx, c.actor, g, c.target, c.role)
			if c.want == "" {
				if err != nil {
					t.Fatalf("Add: %v", err)
				}
				if m.TenantID != g || m.UserID != c.target || m.Role != c.role {
					t.Fatalf("returned member = %+v", m)
				}
				if got := f.roleOf(g, c.target); got != c.role {
					t.Fatalf("stored role = %q, want %q", got, c.role)
				}
				return
			}
			if !errors.Is(err, ErrForbidden) {
				t.Fatalf("want ErrForbidden, got %v", err)
			}
			if got := reasonOf(t, err); got != c.want {
				t.Fatalf("reason = %q, want %q", got, c.want)
			}
			if f.members(g) != before {
				t.Fatal("a refused add must not write")
			}
		})
	}

	t.Run("admin adds a member", func(t *testing.T) {
		if _, err := svc.Add(ctx, admin, g, outsider, access.RoleMember); err != nil {
			t.Fatal(err)
		}
		if f.roleOf(g, outsider) != access.RoleMember {
			t.Fatal("member not stored")
		}
	})

	t.Run("an unknown account is not found, only for an authorised actor", func(t *testing.T) {
		ghost := mustUser(t, newUUID())
		if _, err := svc.Add(ctx, owner, g, ghost, access.RoleMember); !errors.Is(err, ErrNotFound) {
			t.Fatalf("authorised actor: want ErrNotFound, got %v", err)
		}
		if _, err := svc.Add(ctx, reader, g, ghost, access.RoleMember); !errors.Is(err, ErrForbidden) {
			t.Fatalf("unauthorised actor must learn nothing: got %v", err)
		}
	})
}

func TestAddNeverEntersAPersonalTenant(t *testing.T) {
	svc, f := newService(t, active)
	alice, alicePersonal := f.user()
	bob, _ := f.user()

	_, err := svc.Add(context.Background(), alice, alicePersonal, bob, access.RoleMember)
	if got := reasonOf(t, err); got != access.ReasonPersonalUnsupported {
		t.Fatalf("reason = %q", got)
	}
	if f.members(alicePersonal) != 1 {
		t.Fatal("a personal tenant keeps its single owner")
	}
}

func TestChangeRole(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()
	owner, _ := f.user()
	admin, _ := f.user()
	admin2, _ := f.user()
	member, _ := f.user()
	reader, _ := f.user()
	g := f.group(owner)
	f.member(g, admin, access.RoleAdmin)
	f.member(g, admin2, access.RoleAdmin)
	f.member(g, member, access.RoleMember)
	f.member(g, reader, access.RoleReader)

	cases := []struct {
		name   string
		actor  access.UserID
		target access.UserID
		role   access.Role
		want   access.Reason
	}{
		{"owner promotes a member to admin", owner, member, access.RoleAdmin, ""},
		{"admin moves a reader to member", admin, reader, access.RoleMember, ""},
		{"admin may not promote to admin", admin, reader, access.RoleAdmin, access.ReasonRoleChangeDenied},
		{"admin may not touch another admin", admin, admin2, access.RoleReader, access.ReasonRoleChangeDenied},
		{"nobody changes their own role", admin, admin, access.RoleMember, access.ReasonRoleChangeDenied},
		{"an admin cannot self promote to owner", admin, admin, access.RoleOwner, access.ReasonRoleChangeDenied},
		{"owner cannot grant owner (transfer only)", owner, admin2, access.RoleOwner, access.ReasonRoleChangeDenied},
		{"an owner cannot be demoted here", admin, owner, access.RoleReader, access.ReasonRoleChangeDenied},
		{"a non member target is refused", owner, mustUser(t, newUUID()), access.RoleReader, access.ReasonRoleChangeDenied},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := f.roleOf(g, c.target)
			m, err := svc.ChangeRole(ctx, c.actor, g, c.target, c.role)
			if c.want == "" {
				if err != nil {
					t.Fatalf("ChangeRole: %v", err)
				}
				if m.Role != c.role || f.roleOf(g, c.target) != c.role {
					t.Fatalf("role not applied: %+v", m)
				}
				return
			}
			if got := reasonOf(t, err); got != c.want {
				t.Fatalf("reason = %q, want %q (err %v)", got, c.want, err)
			}
			if f.roleOf(g, c.target) != before {
				t.Fatal("a refused change must not write")
			}
		})
	}
	if f.owners(g) != 1 {
		t.Fatal("the owner is untouched")
	}
}

func TestRemove(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()
	owner, _ := f.user()
	admin, _ := f.user()
	admin2, _ := f.user()
	member, _ := f.user()
	reader, _ := f.user()
	g := f.group(owner)
	f.member(g, admin, access.RoleAdmin)
	f.member(g, admin2, access.RoleAdmin)
	f.member(g, member, access.RoleMember)
	f.member(g, reader, access.RoleReader)

	refused := []struct {
		name          string
		actor, target access.UserID
		want          access.Reason
	}{
		{"admin may not remove an admin", admin, admin2, access.ReasonRoleChangeDenied},
		{"nobody removes the owner", admin, owner, access.ReasonRoleChangeDenied},
		{"the owner cannot remove themselves", owner, owner, access.ReasonRoleChangeDenied},
		{"leaving goes through Leave, not Remove", admin, admin, access.ReasonRoleChangeDenied},
		{"a member cannot remove", member, reader, access.ReasonRoleNotPermitted},
	}
	for _, c := range refused {
		t.Run(c.name, func(t *testing.T) {
			before := f.members(g)
			err := svc.Remove(ctx, c.actor, g, c.target)
			if got := reasonOf(t, err); got != c.want {
				t.Fatalf("reason = %q, want %q", got, c.want)
			}
			if f.members(g) != before {
				t.Fatal("a refused removal must not write")
			}
		})
	}

	if err := svc.Remove(ctx, owner, g, admin); err != nil {
		t.Fatalf("owner removes an admin: %v", err)
	}
	if err := svc.Remove(ctx, admin2, g, member); err != nil {
		t.Fatalf("admin removes a member: %v", err)
	}
	if f.roleOf(g, admin) != "" || f.roleOf(g, member) != "" {
		t.Fatal("removed members are gone")
	}
	if f.owners(g) != 1 {
		t.Fatal("the group keeps its owner")
	}
	if err := svc.Remove(ctx, owner, g, member); !errors.Is(err, ErrForbidden) {
		t.Fatalf("removing someone who is not a member: %v", err)
	}
}

func TestLeaveCutsGroupAccessAndKeepsThePersonalTenant(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()
	owner, _ := f.user()
	leaver, leaverPersonal := f.user()
	other, _ := f.user()
	g := f.group(owner)
	f.member(g, leaver, access.RoleMember)
	f.member(g, other, access.RoleReader)

	if err := svc.Leave(ctx, leaver, g); err != nil {
		t.Fatalf("Leave: %v", err)
	}
	if f.roleOf(g, leaver) != "" {
		t.Fatal("the membership must be gone")
	}
	if f.roleOf(leaverPersonal, leaver) != access.RoleOwner || f.members(leaverPersonal) != 1 {
		t.Fatal("the personal tenant must be preserved")
	}
	if f.roleOf(g, owner) != access.RoleOwner || f.roleOf(g, other) != access.RoleReader {
		t.Fatal("other members are untouched")
	}

	// Access is cut: every membership action of the former member is refused,
	// and leaving twice is refused too.
	if err := svc.Leave(ctx, leaver, g); !errors.Is(err, ErrForbidden) {
		t.Fatalf("second leave: %v", err)
	}
	if _, err := svc.Add(ctx, leaver, g, other, access.RoleReader); reasonOf(t, err) != access.ReasonNotMember {
		t.Fatalf("former member acts: %v", err)
	}
	// The personal tenant still serves its owner: the access core agrees.
	dec := access.Decide(access.Request{
		Actor:           leaver,
		Action:          access.ActionTenantView,
		Tenant:          access.Tenant{ID: leaverPersonal, Kind: access.KindPersonal, PersonalOwner: leaver},
		RequestedTenant: leaverPersonal,
		Membership:      &access.Membership{TenantID: leaverPersonal, UserID: leaver, Role: access.RoleOwner},
	})
	if !dec.Allowed {
		t.Fatalf("personal tenant access: %+v", dec)
	}
}

func TestLeaveOfAnOwnerIsRefusedUntilOwnershipIsTransferred(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()
	owner, _ := f.user()
	heir, _ := f.user()
	g := f.group(owner)
	f.member(g, heir, access.RoleAdmin)

	if err := svc.Leave(ctx, owner, g); !errors.Is(err, ErrOwnerMustTransfer) {
		t.Fatalf("want ErrOwnerMustTransfer, got %v", err)
	}
	if f.roleOf(g, owner) != access.RoleOwner {
		t.Fatal("the owner is still there")
	}
	if err := svc.TransferOwnership(ctx, owner, g, heir); err != nil {
		t.Fatal(err)
	}
	if err := svc.Leave(ctx, owner, g); err != nil {
		t.Fatalf("the former owner is now an admin and may leave: %v", err)
	}
	if f.owners(g) != 1 || f.roleOf(g, heir) != access.RoleOwner {
		t.Fatal("the heir owns the group")
	}
}

func TestTransferOwnership(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()
	owner, ownerPersonal := f.user()
	admin, _ := f.user()
	member, _ := f.user()
	reader, _ := f.user()
	outsider, _ := f.user()
	g := f.group(owner)
	f.member(g, admin, access.RoleAdmin)
	f.member(g, member, access.RoleMember)
	f.member(g, reader, access.RoleReader)

	refused := []struct {
		name          string
		actor, target access.UserID
		want          access.Reason
	}{
		{"to oneself", owner, owner, access.ReasonRoleChangeDenied},
		{"to a reader", owner, reader, access.ReasonRoleChangeDenied},
		{"to an outsider", owner, outsider, access.ReasonRoleChangeDenied},
		{"by a non owner", admin, member, access.ReasonRoleNotPermitted},
		{"a self promotion by a member", member, member, access.ReasonRoleNotPermitted},
	}
	for _, c := range refused {
		t.Run("refused "+c.name, func(t *testing.T) {
			err := svc.TransferOwnership(ctx, c.actor, g, c.target)
			if got := reasonOf(t, err); got != c.want {
				t.Fatalf("reason = %q, want %q", got, c.want)
			}
			if f.roleOf(g, owner) != access.RoleOwner || f.owners(g) != 1 {
				t.Fatal("a refused transfer must not write")
			}
		})
	}

	t.Run("a personal tenant has no transfer", func(t *testing.T) {
		err := svc.TransferOwnership(ctx, owner, ownerPersonal, admin)
		if got := reasonOf(t, err); got != access.ReasonPersonalUnsupported {
			t.Fatalf("reason = %q", got)
		}
	})

	if err := svc.TransferOwnership(ctx, owner, g, member); err != nil {
		t.Fatalf("transfer: %v", err)
	}
	if f.roleOf(g, member) != access.RoleOwner || f.roleOf(g, owner) != access.RoleAdmin {
		t.Fatalf("roles after transfer: member=%q former owner=%q", f.roleOf(g, member), f.roleOf(g, owner))
	}
	if f.owners(g) != 1 {
		t.Fatalf("exactly one owner, got %d", f.owners(g))
	}
	if err := svc.TransferOwnership(ctx, owner, g, admin); !errors.Is(err, ErrForbidden) {
		t.Fatalf("the former owner can no longer transfer: %v", err)
	}
}

func TestTenantIsolation(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()
	ownerA, _ := f.user()
	ownerB, _ := f.user()
	onlyB, _ := f.user()
	gA := f.group(ownerA)
	gB := f.group(ownerB)
	f.member(gB, onlyB, access.RoleMember)

	t.Run("an owner of A has no power in B", func(t *testing.T) {
		if _, err := svc.Add(ctx, ownerA, gB, ownerA, access.RoleAdmin); reasonOf(t, err) != access.ReasonNotMember {
			t.Fatalf("add in B: %v", err)
		}
		if err := svc.Remove(ctx, ownerA, gB, onlyB); reasonOf(t, err) != access.ReasonNotMember {
			t.Fatalf("remove in B: %v", err)
		}
		if err := svc.TransferOwnership(ctx, ownerA, gB, onlyB); reasonOf(t, err) != access.ReasonNotMember {
			t.Fatalf("transfer in B: %v", err)
		}
		if f.roleOf(gB, onlyB) != access.RoleMember || f.roleOf(gB, ownerB) != access.RoleOwner || f.roleOf(gB, ownerA) != "" {
			t.Fatal("tenant B must be untouched")
		}
	})

	t.Run("a member of B only cannot be reached through A", func(t *testing.T) {
		if err := svc.Remove(ctx, ownerA, gA, onlyB); reasonOf(t, err) != access.ReasonRoleChangeDenied {
			t.Fatalf("remove from A: %v", err)
		}
		if f.roleOf(gB, onlyB) != access.RoleMember {
			t.Fatal("membership in B must survive")
		}
	})

	t.Run("a tenant that does not exist looks like one the actor is not in", func(t *testing.T) {
		missing := mustTenant(t, newUUID())
		err1 := svc.Leave(ctx, ownerA, missing)
		err2 := svc.Leave(ctx, ownerA, gB)
		if reasonOf(t, err1) != access.ReasonNotMember || reasonOf(t, err2) != access.ReasonNotMember {
			t.Fatalf("got %v / %v", err1, err2)
		}
	})
}

func TestMembershipRightsNeverDependOnKagent(t *testing.T) {
	// Membership changes live in the gateway database. Every success above is
	// obtained with the zero access.Kagent (unavailable); this pins that no
	// operation asks kagent for anything.
	svc, f := newService(t, active)
	owner, _ := f.user()
	candidate, _ := f.user()
	g := f.group(owner)
	if _, err := svc.Add(context.Background(), owner, g, candidate, access.RoleReader); err != nil {
		t.Fatalf("kagent unavailable must not block a membership change: %v", err)
	}
}

func TestArchiveGuardIsMandatoryAndFailsClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("an unwired guard refuses every operation without writing", func(t *testing.T) {
		svc, f := newService(t, FailClosedArchive)
		owner, _ := f.user()
		member, _ := f.user()
		candidate, _ := f.user()
		g := f.group(owner)
		f.member(g, member, access.RoleMember)

		if _, err := svc.Add(ctx, owner, g, candidate, access.RoleReader); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("add: %v", err)
		}
		if err := svc.Leave(ctx, member, g); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("leave: %v", err)
		}
		if err := svc.Remove(ctx, owner, g, member); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("remove: %v", err)
		}
		if err := svc.TransferOwnership(ctx, owner, g, member); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("transfer: %v", err)
		}
		if f.members(g) != 2 || f.roleOf(g, member) != access.RoleMember || f.roleOf(g, candidate) != "" {
			t.Fatal("nothing may be written when the archive state is unknown")
		}
	})

	t.Run("a guard failure hides its cause from the error text", func(t *testing.T) {
		secret := errors.New("connection to 10.0.0.9 refused")
		svc, f := newService(t, ArchiveGuardFunc(func(context.Context, DBTX, tenant.ID) (bool, error) { return false, secret }))
		owner, _ := f.user()
		g := f.group(owner)
		err := svc.Leave(ctx, owner, g)
		if !errors.Is(err, ErrUnavailable) || !errors.Is(err, secret) {
			t.Fatalf("want ErrUnavailable wrapping the cause, got %v", err)
		}
		if strings.Contains(err.Error(), "10.0.0.9") {
			t.Fatal("the cause must not be part of the error text")
		}
	})

	t.Run("an archived group refuses changes but can still be left", func(t *testing.T) {
		svc, f := newService(t, active)
		owner, _ := f.user()
		member, _ := f.user()
		candidate, _ := f.user()
		g := f.group(owner)
		f.member(g, member, access.RoleMember)
		f.archive(g)

		if _, err := svc.Add(ctx, owner, g, candidate, access.RoleReader); reasonOf(t, err) != access.ReasonTenantArchived {
			t.Fatalf("add: %v", err)
		}
		if err := svc.Remove(ctx, owner, g, member); reasonOf(t, err) != access.ReasonTenantArchived {
			t.Fatalf("remove: %v", err)
		}
		if err := svc.TransferOwnership(ctx, owner, g, member); reasonOf(t, err) != access.ReasonTenantArchived {
			t.Fatalf("transfer: %v", err)
		}
		if err := svc.Leave(ctx, member, g); err != nil {
			t.Fatalf("leaving an archived group is allowed: %v", err)
		}
	})

	t.Run("the guard reads inside the transaction, with the tenant row locked", func(t *testing.T) {
		var probeErr error
		var svc *Service
		guard := ArchiveGuardFunc(func(ctx context.Context, q DBTX, id tenant.ID) (bool, error) {
			// Another connection cannot lock the tenant row while the guard runs.
			_, probeErr = svc.db.ExecContext(ctx, `SELECT 1 FROM tenants WHERE id = $1 FOR NO KEY UPDATE NOWAIT`, id.String())
			return false, nil
		})
		var f fixture
		svc, f = newService(t, guard)
		owner, _ := f.user()
		g := f.group(owner)
		if _, err := svc.Add(ctx, owner, g, owner, access.RoleReader); err == nil {
			t.Fatal("setup: expected a refusal")
		}
		if probeErr == nil || !strings.Contains(probeErr.Error(), "55P03") {
			t.Fatalf("the tenant row must be locked while the guard runs, probe = %v", probeErr)
		}
	})
}

func TestDatabaseFailureIsUnavailableAndLeaksNothing(t *testing.T) {
	svc, f := newService(t, active)
	owner, _ := f.user()
	g := f.group(owner)
	_ = svc.db.Close()
	err := svc.Leave(context.Background(), owner, g)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("want ErrUnavailable, got %v", err)
	}
	if strings.Contains(err.Error(), owner.String()) || strings.Contains(err.Error(), g.String()) {
		t.Fatal("ids must not appear in the error text")
	}
}
