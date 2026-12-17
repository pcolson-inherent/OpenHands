package audittest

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

// Store is the whole storage contract.
type Store interface {
	audit.Appender
	audit.Querier
	audit.Purger
}

const (
	suiteTenantA = "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	suiteTenantB = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	suiteAlice   = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	suiteBob     = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

// RunStoreSuite checks a store against the contract of Appender, Querier and
// Purger. The durable store of issue #12 must pass it unchanged. fresh returns
// an empty store for each subtest.
func RunStoreSuite(t *testing.T, fresh func(testing.TB) Store) {
	ctx := context.Background()
	tA, tB := mustTenant(t, suiteTenantA), mustTenant(t, suiteTenantB)
	alice, bob := mustUser(t, suiteAlice), mustUser(t, suiteBob)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	corr, err := audit.ParseCorrelationID("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	ev := func(n int, ten tenant.ID, actor access.UserID, at time.Time) audit.Event {
		return audit.Event{
			ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", n), Time: at,
			Entry: audit.Entry{
				Correlation: corr, Actor: actor, Tenant: ten, Operation: audit.Operation(access.ActionSessionRead),
				Outcome: audit.OutcomeDeny, Reason: access.ReasonSessionPrivate,
				Resource: audit.Resource{Type: audit.ResourceSession},
			},
		}
	}
	put := func(s Store, evs ...audit.Event) {
		t.Helper()
		for _, e := range evs {
			if err := s.Append(ctx, e); err != nil {
				t.Fatalf("Append: %v", err)
			}
		}
	}

	t.Run("a query only sees its tenant and requires one", func(t *testing.T) {
		s := fresh(t)
		put(s, ev(1, tA, alice, base), ev(2, tB, bob, base.Add(time.Second)))

		p, err := s.Query(ctx, audit.Query{Tenant: tA, Limit: 10})
		if err != nil || len(p.Events) != 1 || p.Events[0].Tenant != tA {
			t.Fatalf("got %v, %+v", err, p)
		}
		if _, err := s.Query(ctx, audit.Query{Limit: 10}); !errors.Is(err, audit.ErrInvalidQuery) {
			t.Fatalf("unscoped query: %v, want ErrInvalidQuery", err)
		}
		if _, err := s.Query(ctx, audit.Query{Tenant: tA}); !errors.Is(err, audit.ErrInvalidQuery) {
			t.Fatalf("query without limit: %v, want ErrInvalidQuery", err)
		}
	})

	t.Run("a duplicate id is refused", func(t *testing.T) {
		s := fresh(t)
		put(s, ev(1, tA, alice, base))
		if err := s.Append(ctx, ev(1, tA, alice, base)); !errors.Is(err, audit.ErrDuplicate) {
			t.Fatalf("got %v, want ErrDuplicate", err)
		}
	})

	t.Run("pages are newest first, complete and without repeat", func(t *testing.T) {
		s := fresh(t)
		for i := 1; i <= 7; i++ {
			put(s, ev(i, tA, alice, base.Add(time.Duration(i/2)*time.Second))) // ties on purpose
		}
		var ids []string
		q := audit.Query{Tenant: tA, Limit: 3}
		for pages := 0; ; pages++ {
			if pages > 4 {
				t.Fatal("does not terminate")
			}
			p, err := s.Query(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Events) > 3 {
				t.Fatalf("%d events for limit 3", len(p.Events))
			}
			for _, e := range p.Events {
				if n := len(ids); n > 0 {
					prev := mustFind(t, s, tA, ids[n-1])
					if e.Time.After(prev.Time) {
						t.Fatalf("not newest first: %v after %v", e.Time, prev.Time)
					}
				}
				ids = append(ids, e.ID)
			}
			if p.Next == "" {
				break
			}
			q.Cursor = p.Next
		}
		seen := map[string]bool{}
		for _, id := range ids {
			if seen[id] {
				t.Fatalf("%s repeated", id)
			}
			seen[id] = true
		}
		if len(seen) != 7 {
			t.Fatalf("saw %d of 7", len(seen))
		}
	})

	t.Run("filters", func(t *testing.T) {
		s := fresh(t)
		other := ev(3, tA, bob, base.Add(2*time.Second))
		other.Operation, other.Outcome, other.Reason = audit.OpAuditRead, audit.OutcomeAllow, access.ReasonAllowed
		put(s, ev(1, tA, alice, base), ev(2, tA, alice, base.Add(time.Second)), other)
		count := func(q audit.Query) int {
			t.Helper()
			q.Tenant, q.Limit = tA, 10
			p, err := s.Query(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			return len(p.Events)
		}
		for name, c := range map[string]struct {
			q    audit.Query
			want int
		}{
			"actor":           {audit.Query{Actor: bob}, 1},
			"operation":       {audit.Query{Operation: audit.OpAuditRead}, 1},
			"outcome":         {audit.Query{Outcome: audit.OutcomeDeny}, 2},
			"since inclusive": {audit.Query{Since: base.Add(time.Second)}, 2},
			"until exclusive": {audit.Query{Until: base.Add(time.Second)}, 1},
			"empty window":    {audit.Query{Since: base.Add(time.Hour)}, 0},
		} {
			if got := count(c.q); got != c.want {
				t.Fatalf("%s: %d events, want %d", name, got, c.want)
			}
		}
	})

	t.Run("a malformed cursor is refused", func(t *testing.T) {
		s := fresh(t)
		put(s, ev(1, tA, alice, base))
		if _, err := s.Query(ctx, audit.Query{Tenant: tA, Limit: 1, Cursor: "not-a-cursor"}); !errors.Is(err, audit.ErrInvalidQuery) {
			t.Fatalf("got %v, want ErrInvalidQuery", err)
		}
	})

	t.Run("DeleteBefore removes strictly older events of every tenant", func(t *testing.T) {
		s := fresh(t)
		put(s, ev(1, tA, alice, base), ev(2, tB, bob, base), ev(3, tA, alice, base.Add(time.Hour)))

		n, err := s.DeleteBefore(ctx, base.Add(time.Hour))

		if err != nil || n != 2 {
			t.Fatalf("deleted %d, %v; want 2", n, err)
		}
		p, err := s.Query(ctx, audit.Query{Tenant: tA, Limit: 10})
		if err != nil || len(p.Events) != 1 {
			t.Fatalf("left %v, %+v", err, p)
		}
	})
}

func mustFind(t *testing.T, s Store, ten tenant.ID, id string) audit.Event {
	t.Helper()
	p, err := s.Query(context.Background(), audit.Query{Tenant: ten, Limit: audit.MaxPageSize})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range p.Events {
		if e.ID == id {
			return e
		}
	}
	t.Fatalf("event %s not found", id)
	return audit.Event{}
}

func mustTenant(t testing.TB, s string) tenant.ID {
	t.Helper()
	id, err := tenant.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustUser(t testing.TB, s string) access.UserID {
	t.Helper()
	id, err := access.ParseUserID(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
