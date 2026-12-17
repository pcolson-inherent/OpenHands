package memberships

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

func TestPostgresArchiveGuardReadsTheArchivedAtColumn(t *testing.T) {
	ctx := context.Background()
	db := testDB(t, 4)
	f := fixture{t: t, db: db}
	owner, personal := f.user()
	g := f.realGroup(owner)

	read := func(id tenant.ID) (bool, error) {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		return PostgresArchiveGuard().Archived(ctx, tx, id)
	}

	if archived, err := read(g); err != nil || archived {
		t.Fatalf("a new group is active: archived=%v err=%v", archived, err)
	}
	if archived, err := read(personal); err != nil || archived {
		t.Fatalf("a personal tenant is never archived: archived=%v err=%v", archived, err)
	}
	if err := f.realArchive(ctx, owner, g); err != nil {
		t.Fatal(err)
	}
	if archived, err := read(g); err != nil || !archived {
		t.Fatalf("a group archived by the lifecycle is archived: archived=%v err=%v", archived, err)
	}
	if _, err := read(mustTenant(t, newUUID())); err == nil {
		t.Fatal("an unknown tenant is not classified: the guard must fail, not answer false")
	}
}

// Without migration 0002 there is no archived_at column: whatever the group
// looks like, the guard cannot answer and every operation is refused with
// nothing written.
func TestMissingArchiveColumnFailsClosed(t *testing.T) {
	ctx := context.Background()
	db := newDB(t, 4, migrationPaths[0])
	f := fixture{t: t, db: db}
	owner, _ := f.user()
	member, _ := f.user()
	candidate, _ := f.user()
	gid := newUUID()
	g := mustTenant(t, gid)
	f.tx(
		[]any{`INSERT INTO tenants (id, kind) VALUES ($1, 'group')`, gid},
		[]any{`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1, $2, 'owner')`, gid, owner.String()},
	)
	f.member(g, member, access.RoleMember)

	svc, err := NewService(db, PostgresArchiveGuard(), provision.PolicyBoth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Add(ctx, owner, g, candidate, access.RoleReader); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("add: %v", err)
	}
	if err := svc.Leave(ctx, member, g); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("leave: %v", err)
	}
	if f.members(g) != 2 || f.roleOf(g, candidate) != "" {
		t.Fatal("nothing may be written when the archive column cannot be read")
	}
}

// The group lifecycle store (#8) and the membership service archive and change
// the same tenant row. Whatever the interleaving, a membership change is either
// committed before the archive or refused because of it, never written into an
// archived group afterwards.
func TestRealArchiveRacingAnAdd(t *testing.T) {
	ctx := context.Background()
	svc, f := newService(t, active)

	for i := 0; i < rounds; i++ {
		owner, _ := f.user()
		candidate, _ := f.user()
		g := f.realGroup(owner)

		errs := race(
			func() error { _, err := svc.Add(ctx, owner, g, candidate, access.RoleReader); return err },
			func() error { return f.realArchive(ctx, owner, g) },
		)
		if errs[1] != nil {
			t.Fatalf("round %d: the owner's archive must succeed: %v", i, errs[1])
		}
		if !f.archived(g) {
			t.Fatalf("round %d: the group must end archived", i)
		}
		switch role := f.roleOf(g, candidate); {
		case errs[0] == nil && role == access.RoleReader:
			// Added before the archive.
		case errs[0] != nil && role == "" && reasonOf(t, errs[0]) == access.ReasonTenantArchived:
			// Refused because the archive won.
		default:
			t.Fatalf("round %d: add err=%v stored role=%q", i, errs[0], role)
		}
		requireValidGroup(t, f, g)
	}
}

// Ownership transfer against the owner's archive: archiving needs the owner
// role and transferring needs an active group, so exactly one of them wins.
func TestRealArchiveRacingAnOwnershipTransfer(t *testing.T) {
	ctx := context.Background()
	svc, f := newService(t, active)

	for i := 0; i < rounds; i++ {
		owner, _ := f.user()
		heir, _ := f.user()
		g := f.realGroup(owner)
		f.member(g, heir, access.RoleAdmin)

		errs := race(
			func() error { return svc.TransferOwnership(ctx, owner, g, heir) },
			func() error { return f.realArchive(ctx, owner, g) },
		)
		if successes(errs) != 1 {
			t.Fatalf("round %d: exactly one of transfer/archive wins, got %v", i, errs)
		}
		if errs[0] == nil {
			if f.roleOf(g, heir) != access.RoleOwner || f.roleOf(g, owner) != access.RoleAdmin || f.archived(g) {
				t.Fatalf("round %d: transfer won but state is wrong", i)
			}
		} else {
			if reasonOf(t, errs[0]) != access.ReasonTenantArchived || f.roleOf(g, heir) != access.RoleAdmin || !f.archived(g) {
				t.Fatalf("round %d: archive won, transfer must be refused and write nothing: %v", i, errs[0])
			}
		}
		requireValidGroup(t, f, g)
	}
}

// Leaving stays possible whether or not the archive lands first.
func TestRealArchiveRacingALeave(t *testing.T) {
	ctx := context.Background()
	svc, f := newService(t, active)

	for i := 0; i < rounds; i++ {
		owner, _ := f.user()
		member, personal := f.user()
		g := f.realGroup(owner)
		f.member(g, member, access.RoleMember)

		errs := race(
			func() error { return svc.Leave(ctx, member, g) },
			func() error { return f.realArchive(ctx, owner, g) },
		)
		if errs[0] != nil || errs[1] != nil {
			t.Fatalf("round %d: leave and archive both succeed: %v", i, errs)
		}
		if f.roleOf(g, member) != "" || f.roleOf(personal, member) != access.RoleOwner || !f.archived(g) {
			t.Fatalf("round %d: leave must remove only the group membership of an archived group", i)
		}
	}
}

// The reverse of TestArchiveCommittingDuringAnAddIsSeen, deterministic: a
// membership change has read "active" under the tenant lock and is paused
// before it writes. The real archive must wait for it, so the add lands in a
// group that was still active, and the archive commits right after.
func TestRealArchiveWaitsForAMembershipChangeInFlight(t *testing.T) {
	ctx := context.Background()
	reached, release := make(chan struct{}), make(chan struct{})
	guard := ArchiveGuardFunc(func(ctx context.Context, q DBTX, id tenant.ID) (bool, error) {
		archived, err := PostgresArchiveGuard().Archived(ctx, q, id)
		close(reached)
		<-release
		return archived, err
	})
	svc, f := newService(t, guard)
	owner, _ := f.user()
	cand, _ := f.user()
	g := f.realGroup(owner)

	added := make(chan error, 1)
	go func() { _, err := svc.Add(ctx, owner, g, cand, access.RoleReader); added <- err }()
	<-reached

	archived := make(chan error, 1)
	go func() { archived <- f.realArchive(ctx, owner, g) }()
	select {
	case err := <-archived:
		t.Fatalf("the archive must wait for the membership change holding the tenant lock, finished with %v", err)
	case <-time.After(500 * time.Millisecond):
	}

	close(release)
	if err := <-added; err != nil {
		t.Fatalf("the add saw an active group and must succeed: %v", err)
	}
	if err := <-archived; err != nil {
		t.Fatalf("the archive must succeed once the add committed: %v", err)
	}
	if f.roleOf(g, cand) != access.RoleReader || !f.archived(g) {
		t.Fatal("the member was added to the active group, then the group was archived")
	}
}
