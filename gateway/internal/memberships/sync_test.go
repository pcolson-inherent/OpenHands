package memberships

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
)

// Tests of Config.GroupSync (#11): the effective roles of migration 0011 are
// the ones that count, and an active synchronized membership is never changed,
// removed, transferred to or elevated by a manual operation.

const live = time.Hour // a synchronized grant that is still active

func newSyncService(t *testing.T, opts ...ServiceOption) (*Service, fixture) {
	t.Helper()
	db := testDBSync(t, 20)
	svc, err := NewService(db, active, provision.PolicyBoth, append([]ServiceOption{WithGroupSync()}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return svc, fixture{t: t, db: db}
}

func wantSynced(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrSyncedMembership) {
		t.Fatalf("want ErrSyncedMembership, got %v", err)
	}
	if errors.Is(err, ErrForbidden) || errors.Is(err, ErrConflict) {
		t.Fatalf("a synchronized membership refusal has its own outcome, got %v", err)
	}
}

// Without the option the service ignores synchronized rows completely, even
// when migration 0011 is applied: this is the behaviour of issue #10.
func TestGroupSyncOffIgnoresSynchronizedRows(t *testing.T) {
	db := testDBSync(t, 5)
	svc, err := NewService(db, active, provision.PolicyBoth)
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{t: t, db: db}
	ctx := context.Background()
	owner, _ := f.user()
	syncedAdmin, _ := f.user()
	target, _ := f.user()
	cand, _ := f.user()
	g := f.group(owner)
	f.synced(g, syncedAdmin, access.RoleAdmin, live)
	f.member(g, target, access.RoleMember)
	f.synced(g, target, access.RoleAdmin, live)

	if _, err := svc.Add(ctx, syncedAdmin, g, cand, access.RoleReader); reasonOf(t, err) != access.ReasonNotMember {
		t.Fatalf("a synchronized admin is not a member without GroupSync, got %v", err)
	}
	// The manual row alone decides: the manual member is demoted although a
	// synchronized admin row exists.
	if _, err := svc.ChangeRole(ctx, owner, g, target, access.RoleReader); err != nil {
		t.Fatalf("ChangeRole without GroupSync: %v", err)
	}
	if f.syncedRole(g, target) != access.RoleAdmin {
		t.Fatal("the synchronized row must be untouched")
	}
}

func TestEffectiveRolesOfTheActor(t *testing.T) {
	svc, f := newSyncService(t)
	ctx := context.Background()
	owner, _ := f.user()
	g := f.group(owner)

	syncedAdmin, _ := f.user()
	f.synced(g, syncedAdmin, access.RoleAdmin, live)
	syncedReader, _ := f.user()
	f.synced(g, syncedReader, access.RoleReader, live)
	expiredAdmin, _ := f.user()
	f.synced(g, expiredAdmin, access.RoleAdmin, -time.Minute)
	manualReaderSyncedAdmin, _ := f.user()
	f.member(g, manualReaderSyncedAdmin, access.RoleReader)
	f.synced(g, manualReaderSyncedAdmin, access.RoleAdmin, live)
	manualAdminSyncedReader, _ := f.user()
	f.member(g, manualAdminSyncedReader, access.RoleAdmin)
	f.synced(g, manualAdminSyncedReader, access.RoleReader, live)
	manualAdminExpiredSynced, _ := f.user()
	f.member(g, manualAdminExpiredSynced, access.RoleAdmin)
	f.synced(g, manualAdminExpiredSynced, access.RoleReader, -time.Minute)
	manualReaderExpiredSynced, _ := f.user()
	f.member(g, manualReaderExpiredSynced, access.RoleReader)
	f.synced(g, manualReaderExpiredSynced, access.RoleAdmin, -time.Minute)

	cases := []struct {
		name  string
		actor access.UserID
		want  access.Reason // "" means the add succeeds
	}{
		{"synchronized admin acts as an admin", syncedAdmin, ""},
		{"manual reader with synchronized admin acts as an admin", manualReaderSyncedAdmin, ""},
		{"manual admin with synchronized reader keeps the admin role", manualAdminSyncedReader, ""},
		{"manual admin with an expired synchronized row", manualAdminExpiredSynced, ""},
		{"synchronized reader cannot add", syncedReader, access.ReasonRoleNotPermitted},
		{"an expired synchronized admin is not a member", expiredAdmin, access.ReasonNotMember},
		{"an expired synchronized admin does not lift a manual reader", manualReaderExpiredSynced, access.ReasonRoleNotPermitted},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cand, _ := f.user()
			_, err := svc.Add(ctx, c.actor, g, cand, access.RoleMember)
			if c.want == "" {
				if err != nil {
					t.Fatalf("Add: %v", err)
				}
				if f.roleOf(g, cand) != access.RoleMember {
					t.Fatal("the manual membership must be stored")
				}
				return
			}
			if got := reasonOf(t, err); got != c.want {
				t.Fatalf("reason = %q, want %q", got, c.want)
			}
			if f.roleOf(g, cand) != "" {
				t.Fatal("a refused add must not write")
			}
		})
	}

	t.Run("the strongest role bounds what a synchronized admin can grant", func(t *testing.T) {
		cand, _ := f.user()
		if _, err := svc.Add(ctx, syncedAdmin, g, cand, access.RoleAdmin); reasonOf(t, err) != access.ReasonRoleChangeDenied {
			t.Fatalf("an admin may not add an admin, whatever the source of the role: %v", err)
		}
	})
	t.Run("ownership is never synchronized", func(t *testing.T) {
		heir, _ := f.user()
		f.member(g, heir, access.RoleMember)
		if err := svc.TransferOwnership(ctx, syncedAdmin, g, heir); reasonOf(t, err) != access.ReasonRoleNotPermitted {
			t.Fatalf("a synchronized admin cannot transfer ownership: %v", err)
		}
	})
}

// A synchronized member is in the group because the identity provider says so:
// no manual operation may add to it, change it, remove it or hand it ownership.
func TestSynchronizedOnlyTargetIsProtected(t *testing.T) {
	svc, f := newSyncService(t)
	ctx := context.Background()
	owner, _ := f.user()
	admin, _ := f.user()
	g := f.group(owner)
	f.member(g, admin, access.RoleAdmin)
	target, _ := f.user()
	f.synced(g, target, access.RoleMember, live)

	untouched := func(t *testing.T) {
		t.Helper()
		if f.roleOf(g, target) != "" || f.syncedRole(g, target) != access.RoleMember || f.effectiveRole(g, target) != access.RoleMember {
			t.Fatalf("manual=%q synced=%q effective=%q: nothing may change",
				f.roleOf(g, target), f.syncedRole(g, target), f.effectiveRole(g, target))
		}
	}

	t.Run("a manual add on top is refused (no elevation)", func(t *testing.T) {
		for _, actor := range []access.UserID{owner, admin} {
			if _, err := svc.Add(ctx, actor, g, target, access.RoleReader); reasonOf(t, err) != access.ReasonRoleChangeDenied {
				t.Fatalf("Add: %v", err)
			}
		}
		untouched(t)
	})
	t.Run("change role", func(t *testing.T) {
		for _, role := range []access.Role{access.RoleReader, access.RoleAdmin} {
			_, err := svc.ChangeRole(ctx, owner, g, target, role)
			wantSynced(t, err)
		}
		untouched(t)
	})
	t.Run("remove", func(t *testing.T) {
		wantSynced(t, svc.Remove(ctx, owner, g, target))
		wantSynced(t, svc.Remove(ctx, admin, g, target))
		untouched(t)
	})
	t.Run("ownership transfer", func(t *testing.T) {
		wantSynced(t, svc.TransferOwnership(ctx, owner, g, target))
		untouched(t)
		if f.roleOf(g, owner) != access.RoleOwner || f.owners(g) != 1 {
			t.Fatal("a refused transfer must not demote the owner")
		}
	})
	t.Run("leave", func(t *testing.T) {
		wantSynced(t, svc.Leave(ctx, target, g))
		untouched(t)
	})
}

// A synchronized admin is an admin for the hierarchy of the matrix, whatever
// its manual row says: an admin cannot demote or remove a peer admin.
func TestTargetEffectiveRoleCountsForTheHierarchy(t *testing.T) {
	svc, f := newSyncService(t)
	ctx := context.Background()
	owner, _ := f.user()
	admin, _ := f.user()
	g := f.group(owner)
	f.member(g, admin, access.RoleAdmin)
	peer, _ := f.user()
	f.member(g, peer, access.RoleReader)
	f.synced(g, peer, access.RoleAdmin, live)

	if _, err := svc.ChangeRole(ctx, admin, g, peer, access.RoleReader); reasonOf(t, err) != access.ReasonRoleChangeDenied {
		t.Fatalf("an admin may not demote an effective admin: %v", err)
	}
	if err := svc.Remove(ctx, admin, g, peer); reasonOf(t, err) != access.ReasonRoleChangeDenied {
		t.Fatalf("an admin may not remove an effective admin: %v", err)
	}
	if f.roleOf(g, peer) != access.RoleReader || f.syncedRole(g, peer) != access.RoleAdmin {
		t.Fatal("nothing may change")
	}
}

// A distinct manual right is preserved: manual operations only ever touch the
// manual row, and the synchronized row stays as the provider made it.
func TestDistinctManualRightsArePreserved(t *testing.T) {
	svc, f := newSyncService(t)
	ctx := context.Background()
	owner, _ := f.user()
	g := f.group(owner)

	t.Run("demoting the manual right keeps the synchronized one", func(t *testing.T) {
		u, _ := f.user()
		f.member(g, u, access.RoleAdmin)
		f.synced(g, u, access.RoleReader, live)
		if _, err := svc.ChangeRole(ctx, owner, g, u, access.RoleMember); err != nil {
			t.Fatal(err)
		}
		if f.roleOf(g, u) != access.RoleMember || f.syncedRole(g, u) != access.RoleReader || f.effectiveRole(g, u) != access.RoleMember {
			t.Fatal("only the manual row changes")
		}
	})
	t.Run("a change that does not raise the effective role is allowed", func(t *testing.T) {
		u, _ := f.user()
		f.member(g, u, access.RoleReader)
		f.synced(g, u, access.RoleAdmin, live)
		if _, err := svc.ChangeRole(ctx, owner, g, u, access.RoleMember); err != nil {
			t.Fatal(err)
		}
		if f.roleOf(g, u) != access.RoleMember || f.syncedRole(g, u) != access.RoleAdmin || f.effectiveRole(g, u) != access.RoleAdmin {
			t.Fatal("only the manual row changes")
		}
	})
	t.Run("a manual change that would elevate a synchronized member is refused", func(t *testing.T) {
		u, _ := f.user()
		f.member(g, u, access.RoleReader)
		f.synced(g, u, access.RoleReader, live)
		_, err := svc.ChangeRole(ctx, owner, g, u, access.RoleMember)
		wantSynced(t, err)
		if f.roleOf(g, u) != access.RoleReader || f.effectiveRole(g, u) != access.RoleReader {
			t.Fatal("nothing may change")
		}
	})
	t.Run("removing the manual right keeps the synchronized one", func(t *testing.T) {
		u, _ := f.user()
		f.member(g, u, access.RoleMember)
		f.synced(g, u, access.RoleReader, live)
		if err := svc.Remove(ctx, owner, g, u); err != nil {
			t.Fatal(err)
		}
		if f.roleOf(g, u) != "" || f.syncedRole(g, u) != access.RoleReader || f.effectiveRole(g, u) != access.RoleReader {
			t.Fatal("only the manual row is removed; the member stays through synchronization")
		}
	})
	t.Run("leaving removes the manual right only", func(t *testing.T) {
		u, _ := f.user()
		f.member(g, u, access.RoleMember)
		f.synced(g, u, access.RoleReader, live)
		if err := svc.Leave(ctx, u, g); err != nil {
			t.Fatal(err)
		}
		if f.roleOf(g, u) != "" || f.syncedRole(g, u) != access.RoleReader {
			t.Fatal("the synchronized row is not the user's to leave")
		}
	})
	t.Run("ownership cannot go to an account that is also synchronized", func(t *testing.T) {
		u, _ := f.user()
		f.member(g, u, access.RoleAdmin)
		f.synced(g, u, access.RoleReader, live)
		wantSynced(t, svc.TransferOwnership(ctx, owner, g, u))
		if f.roleOf(g, owner) != access.RoleOwner || f.roleOf(g, u) != access.RoleAdmin || f.owners(g) != 1 {
			t.Fatal("a refused transfer changes nothing")
		}
	})
	t.Run("an expired synchronized row protects nothing", func(t *testing.T) {
		u, _ := f.user()
		f.member(g, u, access.RoleMember)
		f.synced(g, u, access.RoleAdmin, -time.Second)
		if _, err := svc.ChangeRole(ctx, owner, g, u, access.RoleReader); err != nil {
			t.Fatalf("ChangeRole: %v", err)
		}
		if err := svc.Remove(ctx, owner, g, u); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		if f.syncedRole(g, u) != access.RoleAdmin {
			t.Fatal("the expired synchronized row is not ours to delete")
		}
		if _, err := svc.Add(ctx, owner, g, u, access.RoleReader); err != nil {
			t.Fatalf("Add over an expired synchronized row: %v", err)
		}
	})
	t.Run("an expired synchronized member can be given a manual right", func(t *testing.T) {
		u, _ := f.user()
		f.synced(g, u, access.RoleMember, -time.Minute)
		if _, err := svc.Add(ctx, owner, g, u, access.RoleReader); err != nil {
			t.Fatal(err)
		}
		if f.effectiveRole(g, u) != access.RoleReader {
			t.Fatal("effective role from the manual row")
		}
	})
}

// The owner demotion of a transfer is a manual operation on a manual owner row:
// a synchronized row of the previous owner does not get in the way.
func TestTransferWorksWithAnOwnerThatIsAlsoSynchronized(t *testing.T) {
	svc, f := newSyncService(t)
	ctx := context.Background()
	owner, _ := f.user()
	heir, _ := f.user()
	g := f.group(owner)
	f.synced(g, owner, access.RoleReader, live)
	f.member(g, heir, access.RoleMember)
	if err := svc.TransferOwnership(ctx, owner, g, heir); err != nil {
		t.Fatal(err)
	}
	if f.roleOf(g, heir) != access.RoleOwner || f.roleOf(g, owner) != access.RoleAdmin || f.syncedRole(g, owner) != access.RoleReader {
		t.Fatal("roles after transfer")
	}
}

// The audit trace (#27) keeps its meaning: an allowed change reports the role
// of the manual row it moved, a refusal the effective role the decision saw,
// and the protection of a synchronized membership is not an access refusal.
func TestSynchronizedMembershipsKeepTheAuditTrace(t *testing.T) {
	j := &fakeJournal{}
	svc, f := newSyncService(t, WithJournal(j))
	ctx := context.Background()
	owner, _ := f.user()
	admin, _ := f.user()
	g := f.group(owner)
	f.member(g, admin, access.RoleAdmin)
	both, _ := f.user()
	f.member(g, both, access.RoleReader)
	f.synced(g, both, access.RoleAdmin, live)
	only, _ := f.user()
	f.synced(g, only, access.RoleMember, live)

	if _, err := svc.ChangeRole(ctx, owner, g, both, access.RoleMember); err != nil {
		t.Fatal(err)
	}
	if len(j.allowed) != 1 || j.allowed[0].PreviousRole != access.RoleReader || j.allowed[0].NewRole != access.RoleMember {
		t.Fatalf("allowed entries = %+v: the role of the manual row moved", j.allowed)
	}

	// The effective admin is out of reach of an admin: the refusal is traced
	// with the role the decision saw.
	if err := svc.Remove(ctx, admin, g, both); reasonOf(t, err) != access.ReasonRoleChangeDenied {
		t.Fatalf("Remove: %v", err)
	}
	if len(j.denied) != 1 || j.denied[0].PreviousRole != access.RoleAdmin || j.denied[0].Reason != access.ReasonRoleChangeDenied {
		t.Fatalf("denied entries = %+v", j.denied)
	}

	// Protecting a synchronized member is no access refusal and no mutation.
	wantSynced(t, svc.Remove(ctx, owner, g, only))
	if a, d := j.counts(); a != 1 || d != 1 {
		t.Fatalf("journal counts = %d allowed, %d denied: a protected synchronized membership is not traced", a, d)
	}
}

func TestGroupSyncOptionDoesNotNeedAJournalNorChangesPersonalPolicy(t *testing.T) {
	db := testDBSync(t, 5)
	svc, err := NewService(db, active, provision.PolicyPersonal, WithGroupSync())
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{t: t, db: db}
	owner, _ := f.user()
	g := f.group(owner)
	cand, _ := f.user()
	if _, err := svc.Add(context.Background(), owner, g, cand, access.RoleReader); reasonOf(t, err) != ReasonGroupsDisabled {
		t.Fatalf("the personal policy stays closed: %v", err)
	}
}

// Both reads must evaluate expiry at one instant, including when a grant
// expires between two round trips. Capture the database clock used by
// each side of the decision without timing sleeps or racing the server.
func TestStandingUsesOneExpiryInstant(t *testing.T) {
	svc, f := newSyncService(t)
	owner, _ := f.user()
	u, _ := f.user()
	g := f.group(owner)
	f.member(g, u, access.RoleReader)
	f.synced(g, u, access.RoleAdmin, live)
	tx, err := f.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	_, err = tx.Exec(`
CREATE TEMP VIEW synced_memberships AS
SELECT tenant_id, user_id, role, expires_at FROM public.synced_memberships
WHERE set_config('test.synced_at',statement_timestamp()::text,true) IS NOT NULL;
CREATE TEMP VIEW effective_memberships AS
SELECT tenant_id, user_id, role FROM public.effective_memberships
WHERE set_config('test.effective_at',statement_timestamp()::text,true) IS NOT NULL;`)
	if err != nil {
		t.Fatal(err)
	}
	st, err := svc.loadStanding(context.Background(), tx, g, u, true)
	if err != nil || st.effective != access.RoleAdmin {
		t.Fatalf("standing %v: %v", st, err)
	}
	var same bool
	if err := tx.QueryRow(`SELECT current_setting('test.synced_at') = current_setting('test.effective_at')`).Scan(&same); err != nil || !same {
		t.Fatalf("grant and effective role used different expiry instants: %v", err)
	}
}
