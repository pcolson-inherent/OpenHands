package pgstore_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync/groupsynctest"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

func testTenant(t *testing.T, n int) tenant.ID {
	t.Helper()
	id, err := tenant.Parse(fmt.Sprintf("00000000-0000-4000-8000-%012x", n))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func testUser(t *testing.T, n int) access.UserID {
	t.Helper()
	id, err := access.ParseUserID(fmt.Sprintf("00000000-0000-4000-8000-%012x", n))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func replaceMemberships(store groupsync.Store, user access.UserID, grants []groupsync.Grant) error {
	return store.InTx(context.Background(), func(tx groupsync.Tx) error {
		return tx.ReplaceSyncedMemberships(context.Background(), user, grants)
	})
}

func listMemberships(t *testing.T, store groupsync.Store, user access.UserID) []groupsync.Membership {
	t.Helper()
	var out []groupsync.Membership
	err := store.InTx(context.Background(), func(tx groupsync.Tx) error {
		var err error
		out, err = tx.ListMemberships(context.Background(), user)
		return err
	})
	if err != nil {
		t.Fatalf("ListMemberships: %v", err)
	}
	return out
}

func TestStorePassesTheGroupsyncStoreContract(t *testing.T) {
	groupsynctest.RunStoreContract(t, func(t *testing.T) groupsynctest.Fixture {
		return newFixture(t, openDB(t, 40))
	})
}

func TestNewRequiresADatabase(t *testing.T) {
	if _, err := pgstore.New(nil); err == nil {
		t.Error("a nil database was accepted")
	}
}

func TestSynchronizedMembershipsUseTheirOwnTableAndPreserveManualRows(t *testing.T) {
	db := openDB(t, 8)
	f := newFixture(t, db)
	alice := testUser(t, 1)
	tA := testTenant(t, 10)
	if err := f.SeedAccount(fixtureIssuer, "alice", alice); err != nil {
		t.Fatal(err)
	}
	if err := f.SeedTenant(tA, access.KindGroup); err != nil {
		t.Fatal(err)
	}
	if err := f.SeedManual(groupsync.Membership{
		TenantID: tA, UserID: alice, Role: access.RoleReader, Source: groupsync.SourceManual,
	}); err != nil {
		t.Fatal(err)
	}
	expires := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	if err := replaceMemberships(f, alice, []groupsync.Grant{
		{TenantID: tA, Role: access.RoleAdmin, ExpiresAt: expires},
	}); err != nil {
		t.Fatal(err)
	}

	var manualRole, syncedRole string
	var syncedExpires time.Time
	if err := db.QueryRow(
		`SELECT role FROM memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		tA.String(), alice.String()).Scan(&manualRole); err != nil {
		t.Fatal(err)
	}
	if manualRole != string(access.RoleReader) {
		t.Errorf("manual role = %q, want reader", manualRole)
	}
	if err := db.QueryRow(
		`SELECT role, expires_at FROM synced_memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		tA.String(), alice.String()).Scan(&syncedRole, &syncedExpires); err != nil {
		t.Fatal(err)
	}
	if syncedRole != string(access.RoleAdmin) || !syncedExpires.UTC().Equal(expires) {
		t.Errorf("synced row = %q expiring %s, want admin expiring %s", syncedRole, syncedExpires, expires)
	}
	if n := count(t, db, "memberships"); n != 2 { // synthetic owner + alice manual
		t.Errorf("memberships rows = %d, want 2 (manual table untouched by sync)", n)
	}
	if n := count(t, db, "synced_memberships"); n != 1 {
		t.Errorf("synced_memberships rows = %d, want 1", n)
	}
}

func TestConcurrentReplacementsSerializeWithoutDuplicates(t *testing.T) {
	db := openDB(t, 40)
	f := newFixture(t, db)
	alice := testUser(t, 1)
	tA, tB, tC := testTenant(t, 10), testTenant(t, 11), testTenant(t, 12)
	if err := f.SeedAccount(fixtureIssuer, "alice", alice); err != nil {
		t.Fatal(err)
	}
	for _, id := range []tenant.ID{tA, tB, tC} {
		if err := f.SeedTenant(id, access.KindGroup); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.SeedManual(groupsync.Membership{
		TenantID: tA, UserID: alice, Role: access.RoleReader, Source: groupsync.SourceManual,
	}); err != nil {
		t.Fatal(err)
	}
	expires := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	grants := [][]groupsync.Grant{
		{
			{TenantID: tA, Role: access.RoleAdmin, ExpiresAt: expires},
			{TenantID: tB, Role: access.RoleMember, ExpiresAt: expires},
		},
		{
			{TenantID: tA, Role: access.RoleReader, ExpiresAt: expires.Add(time.Minute)},
			{TenantID: tC, Role: access.RoleAdmin, ExpiresAt: expires.Add(time.Minute)},
		},
		{
			{TenantID: tB, Role: access.RoleReader, ExpiresAt: expires.Add(2 * time.Minute)},
		},
	}

	const workers = 12
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		set := grants[i%len(grants)]
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- replaceMemberships(f, alice, set)
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent replace: %v", err)
		}
	}

	ms := listMemberships(t, f, alice)
	var manual int
	var synced []groupsync.Membership
	for _, m := range ms {
		if m.Source == groupsync.SourceManual {
			manual++
			if m.TenantID != tA || m.Role != access.RoleReader {
				t.Errorf("manual row changed: %#v", m)
			}
		} else {
			synced = append(synced, m)
		}
	}
	if manual != 1 {
		t.Fatalf("manual rows = %d, want 1 in %#v", manual, ms)
	}
	seen := map[string]bool{}
	for _, m := range synced {
		key := m.TenantID.String() + "/" + string(m.Role)
		if seen[key] {
			t.Fatalf("duplicate synchronized row in %#v", ms)
		}
		seen[key] = true
	}
	matches := false
	for _, want := range grants {
		if len(synced) != len(want) {
			continue
		}
		ok := true
		for _, g := range want {
			found := false
			for _, m := range synced {
				if m.TenantID == g.TenantID && m.Role == g.Role && m.ExpiresAt.Equal(g.ExpiresAt) {
					found = true
					break
				}
			}
			if !found {
				ok = false
				break
			}
		}
		if ok {
			matches = true
			break
		}
	}
	if !matches {
		t.Fatalf("synchronized rows %#v are not one committed grant set", synced)
	}
}

func TestExpiredSynchronizedRowsRemainListedButInactive(t *testing.T) {
	db := openDB(t, 8)
	f := newFixture(t, db)
	alice := testUser(t, 1)
	tA := testTenant(t, 10)
	if err := f.SeedAccount(fixtureIssuer, "alice", alice); err != nil {
		t.Fatal(err)
	}
	if err := f.SeedTenant(tA, access.KindGroup); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	expired := now.Add(-time.Hour)
	if err := replaceMemberships(f, alice, []groupsync.Grant{
		{TenantID: tA, Role: access.RoleAdmin, ExpiresAt: expired},
	}); err != nil {
		t.Fatal(err)
	}
	ms := listMemberships(t, f, alice)
	if len(ms) != 1 || ms[0].Source != groupsync.SourceSynced || !ms[0].ExpiresAt.Equal(expired) {
		t.Fatalf("ListMemberships = %#v, want expired synchronized row", ms)
	}
	if ms[0].ActiveAt(now) {
		t.Error("expired synchronized row reports active")
	}
	if _, ok := groupsync.ResolveMembership(ms, tA, alice, now); ok {
		t.Error("expired synchronized row resolved into an effective membership")
	}
}

func TestCanceledTransactionRollsBackAndPanicReleasesTheConnection(t *testing.T) {
	db := openDB(t, 1)
	f := newFixture(t, db)
	alice := testUser(t, 1)
	tA := testTenant(t, 10)
	if err := f.SeedAccount(fixtureIssuer, "alice", alice); err != nil {
		t.Fatal(err)
	}
	if err := f.SeedTenant(tA, access.KindGroup); err != nil {
		t.Fatal(err)
	}
	expires := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)

	ctx, cancel := context.WithCancel(context.Background())
	err := f.InTx(ctx, func(tx groupsync.Tx) error {
		if err := tx.ReplaceSyncedMemberships(ctx, alice, []groupsync.Grant{
			{TenantID: tA, Role: access.RoleAdmin, ExpiresAt: expires},
		}); err != nil {
			return err
		}
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled InTx err = %v, want context.Canceled", err)
	}
	if ms := listMemberships(t, f, alice); len(ms) != 0 {
		t.Fatalf("canceled transaction left rows: %#v", ms)
	}

	boom := errors.New("callback panic")
	func() {
		defer func() {
			if recovered := recover(); recovered != boom {
				t.Fatalf("callback panic = %v, want boom", recovered)
			}
		}()
		_ = f.InTx(context.Background(), func(groupsync.Tx) error { panic(boom) })
	}()
	probe, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	if err := db.PingContext(probe); err != nil {
		t.Fatalf("connection unavailable after panic: %v", err)
	}
}

type conflictError struct{ state string }

func (e *conflictError) Error() string    { return "driver conflict" }
func (e *conflictError) SQLState() string { return e.state }

func TestSQLStateConflictsAreReportedAsRetryable(t *testing.T) {
	db := openDB(t, 4)
	f := newFixture(t, db)
	for _, state := range []string{"40001", "40P01"} {
		cause := &conflictError{state: state}
		err := f.InTx(context.Background(), func(groupsync.Tx) error { return cause })
		if !errors.Is(err, groupsync.ErrRetry) {
			t.Errorf("SQLSTATE %s err = %v, want ErrRetry", state, err)
		}
		if !errors.Is(err, cause) {
			t.Errorf("SQLSTATE %s lost the driver cause: %v", state, err)
		}
	}
	other := &conflictError{state: "23514"}
	err := f.InTx(context.Background(), func(groupsync.Tx) error { return other })
	if errors.Is(err, groupsync.ErrRetry) {
		t.Errorf("non-conflict SQLSTATE reported as retryable: %v", err)
	}
	if !errors.Is(err, other) {
		t.Errorf("callback error changed: %v", err)
	}
}

func TestEngineReconcilePersistsAndRevokesSyncedMemberships(t *testing.T) {
	db := openDB(t, 8)
	f := newFixture(t, db)
	alice := testUser(t, 1)
	tA, tB := testTenant(t, 10), testTenant(t, 11)
	const issuer = "https://sso.example/realms/openhands"
	if err := f.SeedAccount(issuer, "alice", alice); err != nil {
		t.Fatal(err)
	}
	for _, id := range []tenant.ID{tA, tB} {
		if err := f.SeedTenant(id, access.KindGroup); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.SeedManual(groupsync.Membership{
		TenantID: tA, UserID: alice, Role: access.RoleReader, Source: groupsync.SourceManual,
	}); err != nil {
		t.Fatal(err)
	}
	table, err := groupsync.NewMappingTable(
		groupsync.Mapping{Issuer: issuer, GroupID: "admins", TenantID: tA, MaxRole: access.RoleAdmin},
		groupsync.Mapping{Issuer: issuer, GroupID: "readers", TenantID: tB, MaxRole: access.RoleReader},
	)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	engine, err := groupsync.NewEngine(f, table, groupsync.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	res, err := engine.Reconcile(ctx, groupsync.VerifiedClaims{
		Issuer: issuer, Subject: "alice", Groups: []string{"admins", "readers"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.UserID != alice || len(res.Grants) != 2 {
		t.Fatalf("first reconcile = %#v", res)
	}
	ms := listMemberships(t, f, alice)
	if len(ms) != 3 {
		t.Fatalf("memberships = %#v, want manual + 2 synced", ms)
	}

	_, err = engine.Reconcile(ctx, groupsync.VerifiedClaims{
		Issuer: issuer, Subject: "alice", Groups: []string{"readers"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ms = listMemberships(t, f, alice)
	if len(ms) != 2 {
		t.Fatalf("after revocation = %#v, want manual + readers synced", ms)
	}
	var manualKept, adminRevoked, readerSynced bool
	for _, m := range ms {
		switch {
		case m.TenantID == tA && m.Source == groupsync.SourceManual && m.Role == access.RoleReader:
			manualKept = true
		case m.TenantID == tA && m.Source == groupsync.SourceSynced:
			adminRevoked = true
		case m.TenantID == tB && m.Source == groupsync.SourceSynced && m.Role == access.RoleReader:
			readerSynced = true
		}
	}
	if !manualKept || adminRevoked || !readerSynced {
		t.Errorf("after revocation memberships = %#v (manualKept=%v adminRevoked=%v readerSynced=%v)",
			ms, manualKept, adminRevoked, readerSynced)
	}
}

func TestReplaceWithRestrictedSyncRole(t *testing.T) {
	db := openDB(t, 1)
	f := newFixture(t, db)
	user, team := testUser(t, 1), testTenant(t, 10)
	if err := f.SeedAccount(fixtureIssuer, "alice", user); err != nil {
		t.Fatal(err)
	}
	if err := f.SeedTenant(team, access.KindGroup); err != nil {
		t.Fatal(err)
	}
	roleName := "sync_writer_" + randomHex(6)
	if _, err := db.Exec(fmt.Sprintf(`CREATE ROLE %[1]s;
 GRANT SELECT, INSERT, DELETE ON synced_memberships TO %[1]s;
 GRANT SELECT, UPDATE(id) ON users TO %[1]s;
 GRANT SELECT, UPDATE(lock_version) ON tenants TO %[1]s;
 SET ROLE %[1]s`, roleName)); err != nil {
		t.Fatal(err)
	}
	for _, role := range []access.Role{access.RoleMember, access.RoleReader} {
		if err := replaceMemberships(f, user, []groupsync.Grant{{TenantID: team, Role: role, ExpiresAt: time.Now().Add(time.Minute)}}); err != nil {
			t.Fatal(err)
		}
		var got string
		if err := db.QueryRow("SELECT role FROM synced_memberships WHERE user_id=$1", user.String()).Scan(&got); err != nil || got != string(role) {
			t.Fatalf("role = %s, error %v", got, err)
		}
	}
}
