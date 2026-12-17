package memberships

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// race runs the functions at the same time, released together, and returns
// their errors in order.
func race(fns ...func() error) []error {
	errs := make([]error, len(fns))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, fn := range fns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = fn()
		}()
	}
	close(start)
	wg.Wait()
	return errs
}

func successes(errs []error) (n int) {
	for _, err := range errs {
		if err == nil {
			n++
		}
	}
	return n
}

// requireValidGroup asserts what the schema promises after any interleaving:
// the group has an owner.
func requireValidGroup(t *testing.T, f fixture, g tenant.ID) {
	t.Helper()
	if f.owners(g) < 1 {
		t.Fatalf("group %s has no owner", g)
	}
}

const rounds = 25

// Two removals racing for the last two owners: whatever the interleaving, one
// owner survives. Removing an owner is refused by access.Decide, so this goes
// through the transactional guard directly (what protects the group if the
// matrix is relaxed or another path reuses it).
func TestTwoConcurrentOwnerRemovalsNeverLeaveAGroupWithoutOwner(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()

	for i := 0; i < rounds; i++ {
		o1, _ := f.user()
		o2, _ := f.user()
		g := f.group(o1, o2)

		removal := func(u access.UserID) func() error {
			return func() error {
				tx, err := svc.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
				if err != nil {
					return err
				}
				defer tx.Rollback()
				if _, found, err := lockTenant(ctx, tx, g); err != nil || !found {
					return errors.Join(err, errors.New("tenant not locked"))
				}
				if err := deleteMember(ctx, tx, g, u); err != nil {
					return err
				}
				return tx.Commit()
			}
		}
		errs := race(removal(o1), removal(o2))

		if successes(errs) != 1 {
			t.Fatalf("round %d: exactly one removal may succeed, got %v", i, errs)
		}
		for _, err := range errs {
			if err != nil && !errors.Is(err, ErrLastOwner) {
				t.Fatalf("round %d: the loser must get ErrLastOwner, got %v", i, err)
			}
		}
		if f.owners(g) != 1 {
			t.Fatalf("round %d: owners = %d", i, f.owners(g))
		}
	}
}

// Two administrators removing the same member at once: one removal, one clean
// refusal.
func TestConcurrentRemovalsOfOneMember(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()
	for i := 0; i < rounds; i++ {
		owner, _ := f.user()
		a1, _ := f.user()
		a2, _ := f.user()
		m, _ := f.user()
		g := f.group(owner)
		f.member(g, a1, access.RoleAdmin)
		f.member(g, a2, access.RoleAdmin)
		f.member(g, m, access.RoleMember)

		errs := race(
			func() error { return svc.Remove(ctx, a1, g, m) },
			func() error { return svc.Remove(ctx, a2, g, m) },
			func() error { return svc.Remove(ctx, owner, g, m) },
		)
		if successes(errs) != 1 {
			t.Fatalf("round %d: one removal wins, got %v", i, errs)
		}
		for _, err := range errs {
			if err != nil && !errors.Is(err, ErrForbidden) {
				t.Fatalf("round %d: losers are refused, got %v", i, err)
			}
		}
		requireValidGroup(t, f, g)
	}
}

// The owner transfers to an heir while the heir leaves: the heir cannot leave
// as owner and the transfer cannot target someone gone.
func TestTransferRacingWithTheHeirLeaving(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()
	var transfers, leaves int
	for i := 0; i < rounds; i++ {
		owner, _ := f.user()
		heir, _ := f.user()
		g := f.group(owner)
		f.member(g, heir, access.RoleAdmin)

		errs := race(
			func() error { return svc.TransferOwnership(ctx, owner, g, heir) },
			func() error { return svc.Leave(ctx, heir, g) },
		)
		requireValidGroup(t, f, g)
		if f.owners(g) != 1 {
			t.Fatalf("round %d: owners = %d (%v)", i, f.owners(g), errs)
		}
		switch {
		case errs[0] == nil && errors.Is(errs[1], ErrOwnerMustTransfer):
			transfers++ // the heir became owner first and cannot leave
			if f.roleOf(g, heir) != access.RoleOwner || f.roleOf(g, owner) != access.RoleAdmin {
				t.Fatalf("round %d: bad roles after transfer", i)
			}
		case errs[1] == nil && errors.Is(errs[0], ErrForbidden):
			leaves++ // the heir left first: the transfer has no target
			if f.roleOf(g, owner) != access.RoleOwner || f.roleOf(g, heir) != "" {
				t.Fatalf("round %d: bad roles after leave", i)
			}
		default:
			t.Fatalf("round %d: impossible outcome %v", i, errs)
		}
	}
	t.Logf("interleavings seen: transfer first %d, leave first %d", transfers, leaves)
}

// The same owner transfers to two different heirs at once: only one transfer
// can happen and there is one owner.
func TestConcurrentTransfersFromOneOwner(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()
	for i := 0; i < rounds; i++ {
		owner, _ := f.user()
		h1, _ := f.user()
		h2, _ := f.user()
		g := f.group(owner)
		f.member(g, h1, access.RoleAdmin)
		f.member(g, h2, access.RoleMember)

		errs := race(
			func() error { return svc.TransferOwnership(ctx, owner, g, h1) },
			func() error { return svc.TransferOwnership(ctx, owner, g, h2) },
		)
		if successes(errs) != 1 {
			t.Fatalf("round %d: exactly one transfer, got %v", i, errs)
		}
		for _, err := range errs {
			if err != nil && !errors.Is(err, ErrForbidden) {
				t.Fatalf("round %d: the loser is refused (it is no longer owner), got %v", i, err)
			}
		}
		if f.owners(g) != 1 || f.roleOf(g, owner) != access.RoleAdmin {
			t.Fatalf("round %d: one owner and the former owner is an admin", i)
		}
	}
}

// A transfer racing with the removal of its target by an administrator.
func TestTransferRacingWithTheRemovalOfItsTarget(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()
	for i := 0; i < rounds; i++ {
		owner, _ := f.user()
		admin, _ := f.user()
		m, _ := f.user()
		g := f.group(owner)
		f.member(g, admin, access.RoleAdmin)
		f.member(g, m, access.RoleMember)

		errs := race(
			func() error { return svc.TransferOwnership(ctx, owner, g, m) },
			func() error { return svc.Remove(ctx, admin, g, m) },
		)
		if successes(errs) != 1 {
			t.Fatalf("round %d: exactly one wins, got %v", i, errs)
		}
		requireValidGroup(t, f, g)
		if f.owners(g) != 1 {
			t.Fatalf("round %d: owners = %d", i, f.owners(g))
		}
		if r := f.roleOf(g, m); r != "" && r != access.RoleOwner {
			t.Fatalf("round %d: the target is gone or the owner, got %q", i, r)
		}
	}
}

// Many callers add the same account at once: one membership, the others see
// "already a member".
func TestConcurrentAddsOfOneAccount(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()
	owner, _ := f.user()
	cand, _ := f.user()
	g := f.group(owner)
	fns := make([]func() error, 8)
	for i := range fns {
		role := []access.Role{access.RoleMember, access.RoleReader}[i%2]
		fns[i] = func() error { _, err := svc.Add(ctx, owner, g, cand, role); return err }
	}
	errs := race(fns...)
	if successes(errs) != 1 {
		t.Fatalf("exactly one add wins, got %v", errs)
	}
	for _, err := range errs {
		if err != nil && !errors.Is(err, ErrForbidden) {
			t.Fatalf("losers are refused, got %v", err)
		}
	}
	if f.members(g) != 2 {
		t.Fatalf("members = %d", f.members(g))
	}
}

// Operations on different tenants do not wait for each other.
func TestTenantLockDoesNotSerializeOtherTenants(t *testing.T) {
	svc, f := newService(t, active)
	ctx := context.Background()
	o1, _ := f.user()
	o2, _ := f.user()
	c, _ := f.user()
	g1, g2 := f.group(o1), f.group(o2)

	tx, err := svc.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, _, err := lockTenant(ctx, tx, g1); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := svc.Add(ctx, o2, g2, c, access.RoleReader); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("an operation on another tenant must not wait")
	}
}

// A group archived by the real lifecycle write (tenants.archived_at, set while
// holding the tenant row lock, as groups/pgstore does) commits while an add is
// in flight. The add must wait for it and then see the archive.
func TestArchiveCommittingDuringAnAddIsSeen(t *testing.T) {
	ctx := context.Background()
	svc, f := newService(t, active)

	owner, _ := f.user()
	cand, _ := f.user()
	g := f.group(owner)

	archiver, err := svc.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer archiver.Rollback()
	if _, _, err := lockTenant(ctx, archiver, g); err != nil {
		t.Fatal(err)
	}
	if _, err := archiver.ExecContext(ctx, `UPDATE tenants SET archived_at = now(), updated_at = now() WHERE id = $1::uuid`, g.String()); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { _, err := svc.Add(ctx, owner, g, cand, access.RoleReader); done <- err }()
	waitForTenantLockWaiter(t, svc.db, done)
	if err := archiver.Commit(); err != nil {
		t.Fatal(err)
	}
	err = <-done
	if reasonOf(t, err) != access.ReasonTenantArchived {
		t.Fatalf("the add must see the archive, got %v", err)
	}
	if f.roleOf(g, cand) != "" {
		t.Fatal("nothing may be written into an archived group")
	}
}

// waitForTenantLockWaiter blocks until a membership operation is waiting on a
// tenant row lock, failing if the operation finished instead.
func waitForTenantLockWaiter(t *testing.T, db *sql.DB, done <-chan error) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := db.QueryRow(
			`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%FOR NO KEY UPDATE%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("the operation must wait for the tenant lock, finished with %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the operation never reached the tenant lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
