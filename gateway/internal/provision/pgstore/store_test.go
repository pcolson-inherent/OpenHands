package pgstore_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision/provisiontest"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

const issuer = "https://keycloak.example.test/realms/canvas"

func TestStorePassesTheContractOnTheRealSchema(t *testing.T) {
	provisiontest.RunStoreContract(t, func(t *testing.T) provision.Store {
		s, err := pgstore.New(openDB(t, 40))
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

func TestNewRequiresADatabase(t *testing.T) {
	if _, err := pgstore.New(nil); err == nil {
		t.Error("a nil database was accepted")
	}
}

func provisioner(t *testing.T, store provision.Store, policy provision.Policy) *provision.Provisioner {
	t.Helper()
	p, err := provision.New(store, policy)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConcurrentConnectionsGiveOneSpacePerIdentity(t *testing.T) {
	db := openDB(t, 40)
	store, _ := pgstore.New(db)
	p := provisioner(t, store, provision.PolicyPersonal)

	const identities, perIdentity = 6, 8
	type outcome struct {
		who int
		res provision.Result
		err error
	}
	start := make(chan struct{})
	out := make(chan outcome, identities*perIdentity)
	var wg sync.WaitGroup
	for who := 0; who < identities; who++ {
		for i := 0; i < perIdentity; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				res, err := p.Provision(context.Background(), provision.Identity{Issuer: issuer, Subject: fmt.Sprintf("sub-%d", who)})
				out <- outcome{who, res, err}
			}()
		}
	}
	close(start)
	wg.Wait()
	close(out)

	first := map[int]provision.Result{}
	for o := range out {
		if o.err != nil {
			t.Fatalf("login of identity %d: %v", o.who, o.err)
		}
		if f, ok := first[o.who]; !ok {
			first[o.who] = o.res
		} else if !reflect.DeepEqual(f, o.res) {
			t.Errorf("identity %d got two spaces: %v and %v", o.who, f, o.res)
		}
	}
	seen := map[string]bool{}
	for who, r := range first {
		if seen[r.PersonalTenant.String()] {
			t.Errorf("identity %d shares its personal tenant with another identity", who)
		}
		seen[r.PersonalTenant.String()] = true
	}
	for table, want := range map[string]int{"users": identities, "external_references": identities, "tenants": identities, "memberships": identities} {
		if got := count(t, db, table); got != want {
			t.Errorf("%s = %d, want %d", table, got, want)
		}
	}
	if n := orphanUsers(t, db); n != 0 {
		t.Errorf("%d orphan accounts left behind", n)
	}
}

func TestLoserOfAnIdentityRaceLeavesNoOrphanAccount(t *testing.T) {
	db := openDB(t, 8)
	store, _ := pgstore.New(db)
	ctx := context.Background()
	candidate := func(n int) provision.AccountID {
		return provision.AccountID(fmt.Sprintf("00000000-0000-4000-8000-%012d", n))
	}
	tenantID := func(n int) tenant.ID {
		id, err := tenant.Parse(fmt.Sprintf("00000000-0000-4000-9000-%012d", n))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	firstInserted, firstMayCommit := make(chan struct{}), make(chan struct{})
	var winner, loser provision.AccountID
	var winnerTenant, loserTenant tenant.ID
	errs := make(chan error, 2)

	go func() { // login A: creates the account, then holds its transaction open
		errs <- store.InTx(ctx, func(tx provision.Tx) (err error) {
			if winner, err = tx.UpsertAccount(ctx, provision.AccountUpsert{Issuer: issuer, Subject: "sub", CandidateID: candidate(1)}); err != nil {
				return err
			}
			if winnerTenant, err = tx.EnsurePersonalTenant(ctx, winner, tenantID(1)); err != nil {
				return err
			}
			close(firstInserted)
			<-firstMayCommit
			return nil
		})
	}()
	<-firstInserted

	go func() { // login B: same identity, parks on A's uncommitted unique key
		errs <- store.InTx(ctx, func(tx provision.Tx) (err error) {
			if loser, err = tx.UpsertAccount(ctx, provision.AccountUpsert{Issuer: issuer, Subject: "sub", CandidateID: candidate(2)}); err != nil {
				return err
			}
			loserTenant, err = tx.EnsurePersonalTenant(ctx, loser, tenantID(2))
			return err
		})
	}()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var waiting int
		if err := db.QueryRow(`SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the second login never reached the unique key held by the first")
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(firstMayCommit)
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}

	if winner != candidate(1) || loser != winner || loserTenant != winnerTenant || winnerTenant != tenantID(1) {
		t.Errorf("winner %s/%s, loser %s/%s: the loser must adopt the winner's account and tenant", winner, winnerTenant, loser, loserTenant)
	}
	for table, want := range map[string]int{"users": 1, "external_references": 1, "tenants": 1, "memberships": 1} {
		if got := count(t, db, table); got != want {
			t.Errorf("%s = %d, want %d", table, got, want)
		}
	}
	if n := orphanUsers(t, db); n != 0 {
		t.Errorf("%d orphan accounts left behind", n)
	}
}

func TestDeadlockIsReportedAsARetryableConflict(t *testing.T) {
	db := openDB(t, 8)
	store, _ := pgstore.New(db)
	ctx := context.Background()
	acct := func(n int) provision.AccountID {
		return provision.AccountID(fmt.Sprintf("00000000-0000-4000-8000-%012d", n))
	}

	// Two logins create the same two identities in opposite order.
	holding := [2]chan struct{}{make(chan struct{}, 1), make(chan struct{}, 1)}
	errs := make(chan error, 2)
	run := func(me int, first, second string) {
		errs <- store.InTx(ctx, func(tx provision.Tx) error {
			if _, err := tx.UpsertAccount(ctx, provision.AccountUpsert{Issuer: issuer, Subject: first, CandidateID: acct(me*10 + 1)}); err != nil {
				return err
			}
			holding[me] <- struct{}{}
			<-holding[1-me]
			_, err := tx.UpsertAccount(ctx, provision.AccountUpsert{Issuer: issuer, Subject: second, CandidateID: acct(me*10 + 2)})
			return err
		})
	}
	go run(0, "a", "b")
	go run(1, "b", "a")

	var retry, ok int
	for i := 0; i < 2; i++ {
		switch err := <-errs; {
		case err == nil:
			ok++
		case errors.Is(err, provision.ErrRetry):
			retry++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if retry != 1 || ok != 1 {
		t.Fatalf("retryable conflicts = %d, commits = %d; want 1 and 1", retry, ok)
	}
	if got := count(t, db, "users"); got != 2 {
		t.Errorf("users = %d, want 2 (the winner's), nothing from the victim", got)
	}
	if n := orphanUsers(t, db); n != 0 {
		t.Errorf("%d orphan accounts left behind", n)
	}
}

func TestFailedTransactionLeavesNoRow(t *testing.T) {
	db := openDB(t, 8)
	store, _ := pgstore.New(db)
	ctx := context.Background()
	boom := errors.New("boom")

	err := store.InTx(ctx, func(tx provision.Tx) error {
		a, err := tx.UpsertAccount(ctx, provision.AccountUpsert{Issuer: issuer, Subject: "sub", CandidateID: "00000000-0000-4000-8000-000000000001"})
		if err != nil {
			return err
		}
		id, _ := tenant.Parse("00000000-0000-4000-9000-000000000001")
		if _, err := tx.EnsurePersonalTenant(ctx, a, id); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the callback error", err)
	}

	cctx, cancel := context.WithCancel(ctx)
	err = store.InTx(cctx, func(tx provision.Tx) error {
		if _, err := tx.UpsertAccount(cctx, provision.AccountUpsert{Issuer: issuer, Subject: "other", CandidateID: "00000000-0000-4000-8000-000000000002"}); err != nil {
			return err
		}
		cancel()
		return nil
	})
	if err == nil {
		t.Error("a canceled transaction committed")
	}

	for _, table := range []string{"users", "external_references", "tenants", "memberships"} {
		if n := count(t, db, table); n != 0 {
			t.Errorf("%s has %d row(s) after failed transactions", table, n)
		}
	}
}

func TestGroupsPolicyStoresAccountsButNoPersonalSpace(t *testing.T) {
	db := openDB(t, 8)
	store, _ := pgstore.New(db)
	groups := provisioner(t, store, provision.PolicyGroups)
	ctx := context.Background()

	a, err := groups.Provision(ctx, provision.Identity{Issuer: issuer, Subject: "alice", Groups: []string{"/team-b", "/team-a"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := groups.Provision(ctx, provision.Identity{Issuer: issuer, Subject: "bob"}); err != nil {
		t.Fatal(err)
	}
	if a.HasPersonalTenant() || !reflect.DeepEqual(a.Groups, []string{"/team-a", "/team-b"}) {
		t.Errorf("result = %v, want groups and no personal tenant", a)
	}
	for table, want := range map[string]int{"users": 2, "external_references": 2, "tenants": 0, "memberships": 0} {
		if got := count(t, db, table); got != want {
			t.Errorf("%s = %d, want %d", table, got, want)
		}
	}

	// Moving to "both" adds the personal space of the same account; going back
	// to "groups" keeps it stored but does not report it.
	both, err := provisioner(t, store, provision.PolicyBoth).Provision(ctx, provision.Identity{Issuer: issuer, Subject: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	back, err := groups.Provision(ctx, provision.Identity{Issuer: issuer, Subject: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if both.AccountID != a.AccountID || !both.HasPersonalTenant() || back.HasPersonalTenant() {
		t.Errorf("policy switch: before %v, both %v, back %v", a, both, back)
	}
	if count(t, db, "tenants") != 1 || count(t, db, "users") != 2 {
		t.Error("switching policy created or removed accounts or tenants")
	}
}

func TestPersonalSpacesAreIsolated(t *testing.T) {
	db := openDB(t, 8)
	store, _ := pgstore.New(db)
	p := provisioner(t, store, provision.PolicyPersonal)
	ctx := context.Background()

	alice, err := p.Provision(ctx, provision.Identity{Issuer: issuer, Subject: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	bob, err := p.Provision(ctx, provision.Identity{Issuer: issuer, Subject: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	if alice.PersonalTenant == bob.PersonalTenant || alice.AccountID == bob.AccountID {
		t.Fatalf("alice %v and bob %v share an account or a space", alice, bob)
	}

	// Every personal tenant has exactly one member: its owner, role owner.
	rows, err := db.Query(`SELECT m.tenant_id::text, m.user_id::text, m.role FROM memberships m ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	members := map[string][2]string{}
	for rows.Next() {
		var tn, user, role string
		if err := rows.Scan(&tn, &user, &role); err != nil {
			t.Fatal(err)
		}
		if _, dup := members[tn]; dup {
			t.Errorf("tenant %s has several members", tn)
		}
		members[tn] = [2]string{user, role}
	}
	if members[alice.PersonalTenant.String()] != [2]string{string(alice.AccountID), "owner"} ||
		members[bob.PersonalTenant.String()] != [2]string{string(bob.AccountID), "owner"} {
		t.Errorf("memberships = %v", members)
	}

	// The schema refuses to let another account into a private space.
	_, err = db.Exec(`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'member')`,
		alice.PersonalTenant.String(), string(bob.AccountID))
	if err == nil {
		t.Error("bob joined alice's personal tenant")
	}
	if n := count(t, db, "memberships"); n != 2 {
		t.Errorf("memberships = %d, want 2", n)
	}
}

type pgSessions struct{ got provision.Result }

func (s *pgSessions) CreateSession(ctx context.Context, w http.ResponseWriter, _ *http.Request, _ oidc.Login) error {
	s.got, _ = provision.ResultFromContext(ctx)
	return nil
}

func TestOIDCLoginsKeepTheSameSpaceAndStoreNoEmail(t *testing.T) {
	db := openDB(t, 8)
	store, _ := pgstore.New(db)
	next := &pgSessions{}
	sc, err := provision.NewSessionCreator(provisioner(t, store, provision.PolicyBoth), next)
	if err != nil {
		t.Fatal(err)
	}
	loginAs := func(subject, email string) provision.Result {
		t.Helper()
		l := oidc.Login{Identity: oidc.Identity{Issuer: issuer, Subject: subject, Email: email, EmailVerified: true, Name: "Alice Martin", PreferredUsername: "amartin", Groups: []string{"/team-a"}}}
		if err := sc.CreateSession(context.Background(), httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), l); err != nil {
			t.Fatal(err)
		}
		return next.got
	}

	before := loginAs("sub-alice", "alice@example.test")
	after := loginAs("sub-alice", "alice.new@example.test")
	other := loginAs("sub-other", "alice@example.test") // same email, other subject: other account
	if !reflect.DeepEqual(before, after) {
		t.Errorf("email change: %v then %v, want the same space", before, after)
	}
	if other.AccountID == before.AccountID || other.PersonalTenant == before.PersonalTenant {
		t.Error("a shared email joined another account's space")
	}

	for _, table := range []string{"users", "external_references", "tenants", "memberships"} {
		rows, err := db.Query(fmt.Sprintf("SELECT t::text FROM %s t", table))
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var row string
			if err := rows.Scan(&row); err != nil {
				t.Fatal(err)
			}
			for _, pii := range []string{"@", "Alice", "amartin", "/team-a"} {
				if strings.Contains(row, pii) {
					t.Errorf("%s stores %q: %s", table, pii, row)
				}
			}
		}
		rows.Close()
	}
}

func TestPanicReleasesTheOnlyConnectionBeforeContextCancellation(t *testing.T) {
	db := openDB(t, 1)
	store, _ := pgstore.New(db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	boom := errors.New("callback panic")
	func() {
		defer func() {
			if recover() != boom {
				t.Fatal("callback panic did not propagate")
			}
		}()
		_ = store.InTx(ctx, func(provision.Tx) error { panic(boom) })
	}()
	probe, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if err := db.PingContext(probe); err != nil {
		t.Fatalf("connection unavailable after panic: %v", err)
	}
}
