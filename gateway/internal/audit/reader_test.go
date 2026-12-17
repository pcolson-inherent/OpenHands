package audit_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// seed records n refusals in each of tenants A and B, one second apart.
func (f *fx) seed(n int) {
	f.t.Helper()
	for i := 0; i < n; i++ {
		for _, ten := range []tenant.ID{f.tA, f.tB} {
			f.clock.Advance(time.Second)
			e := f.entry(ten)
			e.Correlation = mustCorr(f.t, fmt.Sprintf("%032x", i+1))
			f.record(e)
		}
	}
}

func opsOf(p audit.Page, op audit.Operation) []audit.Event {
	var out []audit.Event
	for _, ev := range p.Events {
		if ev.Operation == op {
			out = append(out, ev)
		}
	}
	return out
}

func TestAdminReadsOnlyItsOwnTenantJournal(t *testing.T) {
	f := newFx(t)
	f.members.set(f.tA, f.alice, access.RoleAdmin)
	f.members.set(f.tB, f.bob, access.RoleAdmin)
	f.seed(3)

	page, err := f.list(f.alice, audit.Query{Tenant: f.tA})

	if err != nil {
		t.Fatal(err)
	}
	read := audit.Operation(access.ActionSessionRead)
	if got := len(opsOf(page, read)); got != 3 {
		t.Fatalf("saw %d events of tenant A, want 3", got)
	}
	for _, ev := range page.Events {
		if ev.Tenant != f.tA {
			t.Fatalf("event of tenant %v in tenant A's journal page", ev.Tenant)
		}
	}
	for i := 1; i < len(page.Events); i++ {
		if page.Events[i].Time.After(page.Events[i-1].Time) {
			t.Fatalf("events not newest first at %d", i)
		}
	}
}

func TestAdminOfAnotherTenantIsRefusedAndTheAttemptIsTraced(t *testing.T) {
	f := newFx(t)
	f.members.set(f.tA, f.alice, access.RoleAdmin)
	f.members.set(f.tB, f.bob, access.RoleOwner)
	f.seed(2)

	page, err := f.list(f.alice, audit.Query{Tenant: f.tB})

	is(t, err, audit.ErrForbidden)
	if len(page.Events) != 0 || page.Next != "" {
		t.Fatalf("refused read returned data: %+v", page)
	}
	owner, err := f.list(f.bob, audit.Query{Tenant: f.tB})
	if err != nil {
		t.Fatal(err)
	}
	attempts := opsOf(owner, audit.OpAuditRead)
	var traced bool
	for _, ev := range attempts {
		if ev.Actor == f.alice && ev.Outcome == audit.OutcomeDeny && ev.Reason == access.ReasonNotMember {
			traced = true
		}
	}
	if !traced {
		t.Fatalf("cross-tenant attempt by alice not visible to tenant B owner: %+v", attempts)
	}
	own, err := f.list(f.alice, audit.Query{Tenant: f.tA})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range own.Events {
		if ev.Operation == audit.OpAuditRead && ev.Outcome == audit.OutcomeDeny {
			t.Fatalf("the refusal was also written into the requester's tenant: %+v", ev)
		}
	}
}

func TestReadingFollowsRoleChangesImmediately(t *testing.T) {
	f := newFx(t)
	f.seed(1)
	steps := []struct {
		name string
		set  func()
		want error
	}{
		{"admin", func() { f.members.set(f.tA, f.alice, access.RoleAdmin) }, nil},
		{"demoted to member", func() { f.members.set(f.tA, f.alice, access.RoleMember) }, audit.ErrForbidden},
		{"promoted to admin again", func() { f.members.set(f.tA, f.alice, access.RoleAdmin) }, nil},
		{"demoted to reader", func() { f.members.set(f.tA, f.alice, access.RoleReader) }, audit.ErrForbidden},
		{"made owner", func() { f.members.set(f.tA, f.alice, access.RoleOwner) }, nil},
		{"removed from the group", func() { f.members.remove(f.tA, f.alice) }, audit.ErrForbidden},
	}
	for _, s := range steps {
		s.set()
		_, err := f.list(f.alice, audit.Query{Tenant: f.tA})
		if s.want == nil && err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if s.want != nil {
			is(t, err, s.want)
		}
	}
}

func TestReadingRefusesWhenTheMembershipCannotBeVerified(t *testing.T) {
	t.Run("lookup failure", func(t *testing.T) {
		f := newFx(t)
		f.members.set(f.tA, f.alice, access.RoleOwner)
		f.members.err = errors.New("db down")

		page, err := f.list(f.alice, audit.Query{Tenant: f.tA})

		is(t, err, audit.ErrUnavailable)
		if len(page.Events) != 0 {
			t.Fatal("data returned while the authorizer was down")
		}
		if f.errs.count() == 0 {
			t.Fatal("lookup failure not reported to OnError")
		}
	})
	t.Run("membership of another tenant", func(t *testing.T) {
		f := newFx(t)
		f.members.set(f.tB, f.alice, access.RoleOwner)
		forged := f.tB
		f.members.forged = &forged

		_, err := f.list(f.alice, audit.Query{Tenant: f.tA})

		is(t, err, audit.ErrForbidden)
	})
}

func TestReadingIsItselfTracedAndFailsClosedWithoutTrace(t *testing.T) {
	f := newFx(t)
	f.members.set(f.tA, f.alice, access.RoleOwner)

	page, err := f.list(f.alice, audit.Query{Tenant: f.tA, Operation: audit.OpAuditRead})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Events) != 1 || page.Events[0].Actor != f.alice || page.Events[0].Outcome != audit.OutcomeAllow ||
		page.Events[0].Resource.Type != audit.ResourceAuditLog {
		t.Fatalf("read of the journal not traced: %+v", page.Events)
	}

	broken, err := audit.NewLogger(failingAppender{errors.New("full")}, audit.LoggerOptions{Clock: f.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	r, err := audit.NewReader(audit.ReaderOptions{
		Store: f.store, Authorizer: audit.NewMembershipAuthorizer(f.members), Logger: broken, Clock: f.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.List(context.Background(), f.alice, audit.Query{Tenant: f.tA})
	is(t, err, audit.ErrUnavailable)
	if len(got.Events) != 0 {
		t.Fatal("journal content returned without a trace of the read")
	}
}

// leakyStore ignores the tenant filter, like a buggy SQL adapter.
type leakyStore struct{ all []audit.Event }

func (s leakyStore) Query(context.Context, audit.Query) (audit.Page, error) {
	return audit.Page{Events: s.all}, nil
}

func TestReaderRejectsAStoreThatLeaksAnotherTenant(t *testing.T) {
	f := newFx(t)
	f.members.set(f.tA, f.alice, access.RoleAdmin)
	f.seed(1)
	all, qerr := f.store.Query(context.Background(), audit.Query{Tenant: f.tB, Limit: 10})
	if qerr != nil || len(all.Events) == 0 {
		t.Fatalf("setup: %v", qerr)
	}
	r, err := audit.NewReader(audit.ReaderOptions{
		Store: leakyStore{all.Events}, Authorizer: audit.NewMembershipAuthorizer(f.members), Logger: f.logger, Clock: f.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	page, err := r.List(context.Background(), f.alice, audit.Query{Tenant: f.tA})

	is(t, err, audit.ErrIsolation)
	if len(page.Events) != 0 {
		t.Fatal("foreign events returned")
	}
}

func TestReaderHidesEventsOlderThanTheRetention(t *testing.T) {
	f := newFx(t)
	f.members.set(f.tA, f.alice, access.RoleAdmin)
	f.record(f.entry(f.tA))
	f.clock.Advance(audit.DefaultRetention + time.Hour)
	fresh := f.record(f.entry(f.tA))

	page, err := f.list(f.alice, audit.Query{Tenant: f.tA, Operation: audit.Operation(access.ActionSessionRead)})

	if err != nil {
		t.Fatal(err)
	}
	if len(page.Events) != 1 || page.Events[0].ID != fresh.ID {
		t.Fatalf("expired events still readable: %+v", page.Events)
	}
}

func TestReaderPaginatesAndFilters(t *testing.T) {
	f := newFx(t)
	f.members.set(f.tA, f.alice, access.RoleAdmin)
	f.seed(5)
	readOp := audit.Operation(access.ActionSessionRead)

	seen := map[string]bool{}
	q := audit.Query{Tenant: f.tA, Operation: readOp, Limit: 2}
	for pages := 0; ; pages++ {
		if pages > 5 {
			t.Fatal("pagination does not terminate")
		}
		p, err := f.list(f.alice, q)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Events) > 2 {
			t.Fatalf("page of %d events, limit 2", len(p.Events))
		}
		for _, ev := range p.Events {
			if seen[ev.ID] {
				t.Fatalf("event %s seen twice", ev.ID)
			}
			seen[ev.ID] = true
		}
		if p.Next == "" {
			break
		}
		q.Cursor = p.Next
	}
	if len(seen) != 5 {
		t.Fatalf("paged through %d events, want 5", len(seen))
	}

	got, err := f.list(f.alice, audit.Query{Tenant: f.tA, Operation: readOp, Actor: f.bob})
	if err != nil || len(got.Events) != 0 {
		t.Fatalf("filter by another actor: %v %+v", err, got.Events)
	}
	got, err = f.list(f.alice, audit.Query{Tenant: f.tA, Operation: readOp, Outcome: audit.OutcomeAllow})
	if err != nil || len(got.Events) != 0 {
		t.Fatalf("filter by outcome: %v %+v", err, got.Events)
	}
}

func TestACursorFromAnotherTenantRevealsNothingOfIt(t *testing.T) {
	f := newFx(t)
	f.members.set(f.tA, f.alice, access.RoleAdmin)
	f.members.set(f.tB, f.bob, access.RoleAdmin)
	f.seed(4)
	other, err := f.list(f.bob, audit.Query{Tenant: f.tB, Operation: audit.Operation(access.ActionSessionRead), Limit: 1})
	if err != nil || other.Next == "" {
		t.Fatalf("setup: %v %+v", err, other)
	}

	page, err := f.list(f.alice, audit.Query{Tenant: f.tA, Cursor: other.Next})

	if err != nil && !errors.Is(err, audit.ErrInvalidQuery) {
		t.Fatal(err)
	}
	for _, ev := range page.Events {
		if ev.Tenant != f.tA {
			t.Fatalf("cursor of tenant B exposed %+v", ev)
		}
	}
}

func TestReaderRejectsMalformedQueries(t *testing.T) {
	f := newFx(t)
	f.members.set(f.tA, f.alice, access.RoleAdmin)
	now := f.clock.Now()
	cases := map[string]audit.Query{
		"no tenant":         {},
		"unknown operation": {Tenant: f.tA, Operation: "drop.table"},
		"unknown outcome":   {Tenant: f.tA, Outcome: "meh"},
		"inverted range":    {Tenant: f.tA, Since: now, Until: now.Add(-time.Hour)},
		"negative limit":    {Tenant: f.tA, Limit: -1},
		"hostile cursor":    {Tenant: f.tA, Cursor: "'; DROP TABLE audit; --"},
	}
	for name, q := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := f.list(f.alice, q)
			is(t, err, audit.ErrInvalidQuery)
		})
	}
	if _, err := f.reader.List(context.Background(), access.UserID{}, audit.Query{Tenant: f.tA}); !errors.Is(err, audit.ErrForbidden) {
		t.Fatalf("zero actor: %v, want forbidden", err)
	}
}

func TestReaderClampsTheLimit(t *testing.T) {
	f := newFx(t)
	f.members.set(f.tA, f.alice, access.RoleAdmin)
	f.seed(audit.MaxPageSize + 5)

	page, err := f.list(f.alice, audit.Query{Tenant: f.tA, Limit: audit.MaxPageSize * 10})

	if err != nil {
		t.Fatal(err)
	}
	if len(page.Events) != audit.MaxPageSize {
		t.Fatalf("page of %d, want clamp to %d", len(page.Events), audit.MaxPageSize)
	}
}

func TestReaderTracesWithTheRequestCorrelation(t *testing.T) {
	f := newFx(t)
	f.members.set(f.tA, f.alice, access.RoleAdmin)
	ctx := audit.WithCorrelation(context.Background(), mustCorr(t, corrHex))

	if _, err := f.reader.List(ctx, f.alice, audit.Query{Tenant: f.tA}); err != nil {
		t.Fatal(err)
	}

	evs := f.store.Events()
	if len(evs) != 1 || evs[0].Correlation.String() != corrHex {
		t.Fatalf("trace lost the request correlation: %+v", evs)
	}
}

func TestReaderRejectsExpiredEventsEvenIfStorageIgnoresTheCutoff(t *testing.T) {
	f := newFx(t)
	f.members.set(f.tA, f.alice, access.RoleAdmin)
	old := f.record(f.entry(f.tA))
	f.clock.Advance(audit.DefaultRetention + time.Hour)
	r, err := audit.NewReader(audit.ReaderOptions{
		Store: leakyStore{[]audit.Event{old}}, Authorizer: audit.NewMembershipAuthorizer(f.members), Logger: f.logger, Clock: f.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	page, err := r.List(context.Background(), f.alice, audit.Query{Tenant: f.tA})
	is(t, err, audit.ErrUnavailable)
	if len(page.Events) != 0 {
		t.Fatal("expired event returned")
	}
}
