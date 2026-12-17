package memberships

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
)

// fakeJournal records what the service reports. Its hooks run at the moment of
// the call, so a test can observe the state of the database right then.
type fakeJournal struct {
	mu      sync.Mutex
	allowed []JournalEntry
	denied  []JournalEntry

	allowedErr, deniedErr, readyErr error
	onAllowed                       func(ctx context.Context, tx DBTX, e JournalEntry)
	onDenied                        func(ctx context.Context, db DBTX, e JournalEntry)
}

func (j *fakeJournal) RecordAllowed(ctx context.Context, tx DBTX, e JournalEntry) error {
	if j.onAllowed != nil {
		j.onAllowed(ctx, tx, e)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.allowedErr != nil {
		return j.allowedErr
	}
	j.allowed = append(j.allowed, e)
	return nil
}

func (j *fakeJournal) RecordDenied(ctx context.Context, db DBTX, e JournalEntry) error {
	if j.onDenied != nil {
		j.onDenied(ctx, db, e)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.deniedErr != nil {
		return j.deniedErr
	}
	j.denied = append(j.denied, e)
	return nil
}

func (j *fakeJournal) Ready(context.Context, DBTX) error { return j.readyErr }

func (j *fakeJournal) counts() (allowed, denied int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.allowed), len(j.denied)
}

func newJournaledService(t *testing.T, j Journal, maxConns int) (*Service, fixture) {
	t.Helper()
	db := testDB(t, maxConns)
	svc, err := NewService(db, active, provision.PolicyBoth, WithJournal(j))
	if err != nil {
		t.Fatal(err)
	}
	return svc, fixture{t: t, db: db}
}

var correlationShape = regexp.MustCompile(`\A[0-9a-f-]{16,64}\z`)

func TestWithJournalRefusesNil(t *testing.T) {
	db := testDB(t, 2)
	if _, err := NewService(db, active, provision.PolicyBoth, WithJournal(nil)); err == nil {
		t.Fatal("an explicit activation needs a journal: nil must be refused, not silently ignored")
	}
}

// mutation is one of the five operations with the entry it must leave.
type mutation struct {
	name string
	// run builds the group and returns the call to run plus the expected entry.
	run func(t *testing.T, svc *Service, f fixture) (call func() error, want JournalEntry)
}

func mutations() []mutation {
	return []mutation{
		{"add", func(t *testing.T, svc *Service, f fixture) (func() error, JournalEntry) {
			owner, _ := f.user()
			cand, _ := f.user()
			g := f.group(owner)
			return func() error { _, err := svc.Add(context.Background(), owner, g, cand, access.RoleMember); return err },
				JournalEntry{Actor: owner, Tenant: g, Action: access.ActionMembershipAdd, Target: cand, NewRole: access.RoleMember}
		}},
		{"change role", func(t *testing.T, svc *Service, f fixture) (func() error, JournalEntry) {
			owner, _ := f.user()
			m, _ := f.user()
			g := f.group(owner)
			f.member(g, m, access.RoleMember)
			return func() error {
					_, err := svc.ChangeRole(context.Background(), owner, g, m, access.RoleReader)
					return err
				},
				JournalEntry{Actor: owner, Tenant: g, Action: access.ActionMembershipChangeRole, Target: m, PreviousRole: access.RoleMember, NewRole: access.RoleReader}
		}},
		{"remove", func(t *testing.T, svc *Service, f fixture) (func() error, JournalEntry) {
			owner, _ := f.user()
			m, _ := f.user()
			g := f.group(owner)
			f.member(g, m, access.RoleReader)
			return func() error { return svc.Remove(context.Background(), owner, g, m) },
				JournalEntry{Actor: owner, Tenant: g, Action: access.ActionMembershipRemove, Target: m, PreviousRole: access.RoleReader}
		}},
		{"leave", func(t *testing.T, svc *Service, f fixture) (func() error, JournalEntry) {
			owner, _ := f.user()
			m, _ := f.user()
			g := f.group(owner)
			f.member(g, m, access.RoleMember)
			return func() error { return svc.Leave(context.Background(), m, g) },
				JournalEntry{Actor: m, Tenant: g, Action: access.ActionMembershipLeave, Target: m}
		}},
		{"ownership transfer", func(t *testing.T, svc *Service, f fixture) (func() error, JournalEntry) {
			owner, _ := f.user()
			heir, _ := f.user()
			g := f.group(owner)
			f.member(g, heir, access.RoleAdmin)
			return func() error { return svc.TransferOwnership(context.Background(), owner, g, heir) },
				JournalEntry{Actor: owner, Tenant: g, Action: access.ActionOwnershipTransfer, Target: heir, PreviousRole: access.RoleAdmin, NewRole: access.RoleOwner}
		}},
	}
}

func checkEntry(t *testing.T, got, want JournalEntry) {
	t.Helper()
	if !correlationShape.MatchString(got.Correlation) {
		t.Fatalf("correlation %q is not a server correlation id", got.Correlation)
	}
	want.Correlation = got.Correlation
	if got != want {
		t.Fatalf("entry = %+v\nwant   %+v", got, want)
	}
}

// The entry of an allowed change is written through the transaction of the
// change: the journal sees the new state, no other session does yet.
func TestAllowedEntryIsWrittenInTheTransactionOfTheChange(t *testing.T) {
	// Role of the target before the call, and as the journal sees it.
	roles := map[string][2]access.Role{
		"add":                {"", access.RoleMember},
		"change role":        {access.RoleMember, access.RoleReader},
		"remove":             {access.RoleReader, ""},
		"leave":              {access.RoleMember, ""},
		"ownership transfer": {access.RoleAdmin, access.RoleOwner},
	}
	for _, m := range mutations() {
		t.Run(m.name, func(t *testing.T) {
			j := &fakeJournal{}
			svc, f := newJournaledService(t, j, 5)
			call, want := m.run(t, svc, f)
			wantOutside, wantInside := roles[m.name][0], roles[m.name][1]

			var gotInside, gotOutside access.Role
			var gotTx bool
			j.onAllowed = func(ctx context.Context, tx DBTX, e JournalEntry) {
				_, gotTx = tx.(*sql.Tx)
				var r string
				err := tx.QueryRowContext(ctx, `SELECT coalesce((SELECT role FROM memberships WHERE tenant_id=$1 AND user_id=$2),'')`,
					want.Tenant.String(), want.Target.String()).Scan(&r)
				if err != nil {
					t.Error(err)
				}
				gotInside, gotOutside = access.Role(r), f.roleOf(want.Tenant, want.Target)
			}
			if err := call(); err != nil {
				t.Fatal(err)
			}
			if !gotTx {
				t.Fatal("RecordAllowed must receive the transaction of the change")
			}
			if gotInside != wantInside || gotOutside != wantOutside {
				t.Fatalf("while journaling: transaction sees %q (want %q), other sessions see %q (want %q)",
					gotInside, wantInside, gotOutside, wantOutside)
			}
			if got := f.roleOf(want.Tenant, want.Target); got != wantInside {
				t.Fatalf("after commit the role is %q, want %q", got, wantInside)
			}
			if a, d := j.counts(); a != 1 || d != 0 {
				t.Fatalf("allowed=%d denied=%d, want 1 and 0", a, d)
			}
			checkEntry(t, j.allowed[0], want)
		})
	}
}

// If the journal cannot be written, the change does not happen.
func TestJournalFailureRollsTheChangeBack(t *testing.T) {
	for _, m := range mutations() {
		t.Run(m.name, func(t *testing.T) {
			j := &fakeJournal{allowedErr: errors.New("driver text with SECRET-VALUE")}
			svc, f := newJournaledService(t, j, 5)
			call, want := m.run(t, svc, f)
			before := f.members(want.Tenant)
			roleBefore := f.roleOf(want.Tenant, want.Target)
			actorBefore := f.roleOf(want.Tenant, want.Actor)

			err := call()
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("want ErrUnavailable (no change without a trace), got %v", err)
			}
			if strings.Contains(err.Error(), "SECRET-VALUE") {
				t.Fatalf("the error text must not carry the cause: %q", err)
			}
			if f.members(want.Tenant) != before || f.roleOf(want.Tenant, want.Target) != roleBefore ||
				f.roleOf(want.Tenant, want.Actor) != actorBefore {
				t.Fatal("the change must be rolled back when its journal entry cannot be written")
			}
		})
	}
}

// A refusal is recorded once the transaction is rolled back, through the pool.
func TestRefusalIsRecordedAfterTheRollback(t *testing.T) {
	j := &fakeJournal{}
	// One connection only: a journal write attempted while the refused
	// transaction is still open would wait for itself and time out.
	svc, f := newJournaledService(t, j, 1)
	owner, _ := f.user()
	admin, _ := f.user()
	member, _ := f.user()
	g := f.group(owner)
	f.member(g, admin, access.RoleAdmin)
	f.member(g, member, access.RoleMember)

	j.onDenied = func(ctx context.Context, db DBTX, e JournalEntry) {
		if _, isTx := db.(*sql.Tx); isTx {
			t.Error("RecordDenied must not run inside the refused transaction")
		}
		var n int
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM memberships WHERE tenant_id=$1`, g.String()).Scan(&n); err != nil {
			t.Errorf("the refused transaction still holds its connection: %v", err)
		}
	}

	// An admin may not promote to admin (role_change_denied).
	_, err := svc.ChangeRole(context.Background(), admin, g, member, access.RoleAdmin)
	if reasonOf(t, err) != access.ReasonRoleChangeDenied {
		t.Fatalf("setup: %v", err)
	}
	if a, d := j.counts(); a != 0 || d != 1 {
		t.Fatalf("allowed=%d denied=%d, want 0 and 1", a, d)
	}
	checkEntry(t, j.denied[0], JournalEntry{
		Actor: admin, Tenant: g, Action: access.ActionMembershipChangeRole, Target: member,
		Reason: access.ReasonRoleChangeDenied, PreviousRole: access.RoleMember, NewRole: access.RoleAdmin,
	})
	if f.roleOf(g, member) != access.RoleMember {
		t.Fatal("a refused change must not write")
	}
}

func TestRefusalsAreRecordedWithTheirReason(t *testing.T) {
	j := &fakeJournal{}
	svc, f := newJournaledService(t, j, 5)
	ctx := context.Background()
	owner, _ := f.user()
	member, _ := f.user()
	outsider, _ := f.user()
	cand, _ := f.user()
	g := f.group(owner)
	f.member(g, member, access.RoleMember)
	f.group(outsider) // the outsider owns a group of their own: that journal gets nothing

	cases := []struct {
		name string
		call func() error
		want JournalEntry
	}{
		{"a member cannot add", func() error { _, err := svc.Add(ctx, member, g, cand, access.RoleReader); return err },
			JournalEntry{Actor: member, Tenant: g, Action: access.ActionMembershipAdd, Target: cand, Reason: access.ReasonRoleNotPermitted, NewRole: access.RoleReader}},
		{"an outsider (member of another group) is not a member here", func() error { _, err := svc.Add(ctx, outsider, g, cand, access.RoleReader); return err },
			JournalEntry{Actor: outsider, Tenant: g, Action: access.ActionMembershipAdd, Target: cand, Reason: access.ReasonNotMember, NewRole: access.RoleReader}},
		{"an owner leaving is told to transfer", func() error { return svc.Leave(ctx, owner, g) },
			JournalEntry{Actor: owner, Tenant: g, Action: access.ActionMembershipLeave, Target: owner, Reason: access.ReasonRoleNotPermitted}},
		{"owner may not be removed", func() error { return svc.Remove(ctx, member, g, owner) },
			JournalEntry{Actor: member, Tenant: g, Action: access.ActionMembershipRemove, Target: owner, Reason: access.ReasonRoleNotPermitted, PreviousRole: access.RoleOwner}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, d0 := j.counts()
			err := c.call()
			if err == nil || !(errors.Is(err, ErrForbidden) || errors.Is(err, ErrOwnerMustTransfer)) {
				t.Fatalf("want a refusal, got %v", err)
			}
			if _, d := j.counts(); d != d0+1 {
				t.Fatalf("denied entries went from %d to %d, want exactly one more", d0, d)
			}
			got := j.denied[d0]
			checkEntry(t, got, c.want)
		})
	}
}

// A role the journal cannot hold is left out of the entry, not copied.
func TestAnUnknownRoleIsNotCopiedIntoTheEntry(t *testing.T) {
	j := &fakeJournal{}
	svc, f := newJournaledService(t, j, 3)
	owner, _ := f.user()
	member, _ := f.user()
	g := f.group(owner)
	f.member(g, member, access.RoleMember)
	if _, err := svc.ChangeRole(context.Background(), owner, g, member, access.Role("root")); !errors.Is(err, ErrForbidden) {
		t.Fatalf("got %v", err)
	}
	if len(j.denied) != 1 || j.denied[0].NewRole != "" || j.denied[0].PreviousRole != access.RoleMember {
		t.Fatalf("entries = %+v", j.denied)
	}
}

// Only refusals of the access core by an existing tenant are traced.
func TestNothingElseIsJournaled(t *testing.T) {
	ctx := context.Background()
	t.Run("unknown tenant: no journal to write in", func(t *testing.T) {
		j := &fakeJournal{}
		svc, f := newJournaledService(t, j, 3)
		u, _ := f.user()
		c, _ := f.user()
		if _, err := svc.Add(ctx, u, mustTenant(t, newUUID()), c, access.RoleMember); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		if a, d := j.counts(); a+d != 0 {
			t.Fatalf("allowed=%d denied=%d", a, d)
		}
	})
	t.Run("personal policy closes before any read", func(t *testing.T) {
		j := &fakeJournal{}
		db := testDB(t, 3)
		svc, err := NewService(db, active, provision.PolicyPersonal, WithJournal(j))
		if err != nil {
			t.Fatal(err)
		}
		f := fixture{t: t, db: db}
		owner, _ := f.user()
		g := f.group(owner)
		if err := svc.Leave(ctx, owner, g); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
		if a, d := j.counts(); a+d != 0 {
			t.Fatalf("allowed=%d denied=%d", a, d)
		}
	})
	t.Run("an allowed change that fails is not an event", func(t *testing.T) {
		j := &fakeJournal{}
		svc, f := newJournaledService(t, j, 3)
		owner, _ := f.user()
		g := f.group(owner)
		if _, err := svc.Add(ctx, owner, g, mustUser(t, newUUID()), access.RoleMember); !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		if a, d := j.counts(); a+d != 0 {
			t.Fatalf("allowed=%d denied=%d", a, d)
		}
	})
}

// The refusal stays a refusal when its own trace cannot be written.
func TestRefusalSurvivesAJournalFailure(t *testing.T) {
	j := &fakeJournal{deniedErr: errors.New("journal down")}
	svc, f := newJournaledService(t, j, 3)
	owner, _ := f.user()
	member, _ := f.user()
	g := f.group(owner)
	f.member(g, member, access.RoleMember)
	_, err := svc.Add(context.Background(), member, g, mustUser(t, newUUID()), access.RoleReader)
	if reasonOf(t, err) != access.ReasonRoleNotPermitted {
		t.Fatalf("got %v", err)
	}
}

func TestCorrelationIsAServerValue(t *testing.T) {
	j := &fakeJournal{}
	svc, f := newJournaledService(t, j, 3)
	owner, _ := f.user()
	g := f.group(owner)
	var targets []access.UserID
	for i := 0; i < 4; i++ {
		u, _ := f.user()
		targets = append(targets, u)
	}

	given := "0123456789abcdef0123456789abcdef"
	if _, err := svc.Add(WithCorrelation(context.Background(), given), owner, g, targets[0], access.RoleMember); err != nil {
		t.Fatal(err)
	}
	if j.allowed[0].Correlation != given {
		t.Fatalf("the correlation of the request context must be kept, got %q", j.allowed[0].Correlation)
	}
	for i, bad := range []string{"", "short", "UPPERCASE0123456789abcdef", "text with spaces and a secret", strings.Repeat("a", 65)} {
		before := len(j.allowed)
		if _, err := svc.Add(WithCorrelation(context.Background(), bad), owner, g, targets[1], access.RoleMember); err != nil {
			t.Fatal(err)
		}
		if got := j.allowed[before].Correlation; got == bad || !correlationShape.MatchString(got) {
			t.Fatalf("case %d: %q must be replaced by a server id, got %q", i, bad, got)
		}
		if err := svc.Remove(context.Background(), owner, g, targets[1]); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	for _, e := range j.allowed[1:] {
		if seen[e.Correlation] {
			t.Fatal("an id generated by the server must be fresh for each call")
		}
		seen[e.Correlation] = true
	}
}

// Through the handler the correlation is the X-Request-Id the server issued,
// never a value the client sent.
func TestHandlerCorrelatesWithTheServerRequestID(t *testing.T) {
	j := &fakeJournal{}
	svc, f := newJournaledService(t, j, 5)
	owner, _ := f.user()
	member, _ := f.user()
	cand, _ := f.user()
	g := f.group(owner)
	f.member(g, member, access.RoleMember)

	var who access.UserID
	h, err := NewHandler(svc, authFunc(func(*http.Request) (access.UserID, error) { return who, nil }), nil)
	if err != nil {
		t.Fatal(err)
	}
	a := api{t: t, h: h}
	forged := []string{"X-Request-Id", "forged-by-the-client-0000", "X-Correlation-Id", "deadbeefdeadbeefdeadbeef", "Traceparent", "00-deadbeefdeadbeefdeadbeefdeadbeef-0000000000000000-01"}
	path := "/v1/tenants/" + g.String() + "/members"

	who = owner
	ok := a.do("POST", path, `{"user_id":"`+cand.String()+`","role":"reader"}`, forged...)
	if ok.status != 201 {
		t.Fatalf("%d %s", ok.status, ok.body)
	}
	if id := ok.header.Get("X-Request-Id"); id == "" || id == "forged-by-the-client-0000" || j.allowed[0].Correlation != id {
		t.Fatalf("allowed correlation %q, response id %q", j.allowed[0].Correlation, id)
	}

	who = member
	no := a.do("POST", path, `{"user_id":"`+cand.String()+`","role":"reader"}`, forged...)
	if no.status != 403 {
		t.Fatalf("%d %s", no.status, no.body)
	}
	no.code(t)
	if id := no.header.Get("X-Request-Id"); j.denied[0].Correlation != id || !strings.Contains(no.body, id) {
		t.Fatalf("denied correlation %q, response id %q, body %s", j.denied[0].Correlation, id, no.body)
	}
}

func TestNewPostgresHandlerChecksTheJournalOnlyWhenEnabled(t *testing.T) {
	db := testDB(t, 3)
	base := Config{DB: db, Sessions: sessions{}, Policy: provision.PolicyBoth}

	if _, err := NewPostgresHandler(base); err != nil {
		t.Fatalf("a journal is optional: %v", err)
	}
	c := base
	c.Journal = &fakeJournal{}
	if _, err := NewPostgresHandler(c); err != nil {
		t.Fatalf("a ready journal must be accepted: %v", err)
	}
	c.Journal = &fakeJournal{readyErr: errors.New("not ready")}
	if h, err := NewPostgresHandler(c); err == nil || h != nil {
		t.Fatal("an enabled journal that is not ready must stop the mount, not fail on the first change")
	}
}
