package pgstore_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/pgstore"
)

var base = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func ids(evs []audit.Event) []string {
	out := make([]string, len(evs))
	for i, e := range evs {
		out[i] = e.ID
	}
	return out
}

// walk reads every page of q and returns the ids in the order received.
func walk(t *testing.T, s interface {
	Query(ctx context.Context, q audit.Query) (audit.Page, error)
}, q audit.Query) []string {
	t.Helper()
	var all []string
	for pages := 0; ; pages++ {
		if pages > 1000 {
			t.Fatal("does not terminate")
		}
		p, err := s.Query(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Events) > q.Limit {
			t.Fatalf("%d events for a limit of %d", len(p.Events), q.Limit)
		}
		all = append(all, ids(p.Events)...)
		if p.Next == "" {
			return all
		}
		if len(p.Events) == 0 {
			t.Fatal("a next cursor with an empty page")
		}
		q.Cursor = p.Next
	}
}

func TestQueryNeverReturnsAnotherTenant(t *testing.T) {
	s := newStore(t)
	// Same actor, same correlation, same instant, same everything but the tenant.
	for i := 0; i < 5; i++ {
		for _, ten := range []string{tenantAID, tenantBID} {
			if err := s.Append(ctx, event(t, ten, aliceID, base)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, ten := range []string{tenantAID, tenantBID} {
		q := audit.Query{Tenant: mustTenant(t, ten), Limit: 3}
		seen := 0
		for {
			p, err := s.Query(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range p.Events {
				if e.Tenant.String() != ten {
					t.Fatalf("a query of %s returned an event of %s", ten, e.Tenant)
				}
				seen++
			}
			if p.Next == "" {
				break
			}
			q.Cursor = p.Next
		}
		if seen != 5 {
			t.Fatalf("tenant %s: %d events, want 5", ten, seen)
		}
	}
}

// A cursor issued for one tenant, replayed against another, can only move
// through the second tenant's own events: no event of the first leaks.
func TestACursorOfAnotherTenantLeaksNothing(t *testing.T) {
	s := newStore(t)
	for i := 0; i < 6; i++ {
		_ = s.Append(ctx, event(t, tenantAID, aliceID, base.Add(time.Duration(i)*time.Second)))
		_ = s.Append(ctx, event(t, tenantBID, bobID, base.Add(time.Duration(i)*time.Second)))
	}
	pa, err := s.Query(ctx, audit.Query{Tenant: mustTenant(t, tenantAID), Limit: 2})
	if err != nil || pa.Next == "" {
		t.Fatalf("%v, %+v", err, pa)
	}

	pb, err := s.Query(ctx, audit.Query{Tenant: mustTenant(t, tenantBID), Limit: 10, Cursor: pa.Next})

	if err != nil && !errors.Is(err, audit.ErrInvalidQuery) {
		t.Fatal(err)
	}
	for _, e := range pb.Events {
		if e.Tenant.String() != tenantBID {
			t.Fatalf("leaked an event of %s", e.Tenant)
		}
	}
}

func TestQueryRefusesWhatItCannotAnswerSafely(t *testing.T) {
	s := newStore(t)
	ten := mustTenant(t, tenantAID)
	_ = s.Append(ctx, event(t, tenantAID, aliceID, base))
	good := "1767225600000000.00000000-0000-4000-8000-000000000001"
	cases := map[string]audit.Query{
		"no tenant":             {Limit: 1},
		"no limit":              {Tenant: ten},
		"negative limit":        {Tenant: ten, Limit: -1},
		"limit above the max":   {Tenant: ten, Limit: audit.MaxPageSize + 1},
		"unknown operation":     {Tenant: ten, Limit: 1, Operation: "x; DROP TABLE audit_events"},
		"unknown outcome":       {Tenant: ten, Limit: 1, Outcome: "maybe"},
		"cursor without a dot":  {Tenant: ten, Limit: 1, Cursor: "not-a-cursor"},
		"cursor without an id":  {Tenant: ten, Limit: 1, Cursor: "1767225600000000."},
		"cursor without a time": {Tenant: ten, Limit: 1, Cursor: ".00000000-0000-4000-8000-000000000001"},
		"cursor id not a uuid":  {Tenant: ten, Limit: 1, Cursor: "1767225600000000.abc"},
		"cursor id upper case":  {Tenant: ten, Limit: 1, Cursor: "1767225600000000.00000000-0000-4000-8000-00000000000A"},
		"cursor time not int":   {Tenant: ten, Limit: 1, Cursor: "1.5.00000000-0000-4000-8000-000000000001"},
		"cursor time signed +":  {Tenant: ten, Limit: 1, Cursor: "+1767225600000000.00000000-0000-4000-8000-000000000001"},
		"cursor time padded":    {Tenant: ten, Limit: 1, Cursor: "01767225600000000.00000000-0000-4000-8000-000000000001"},
		"cursor time overflow":  {Tenant: ten, Limit: 1, Cursor: "99999999999999999999." + good[strings.Index(good, ".")+1:]},
		"cursor out of range":   {Tenant: ten, Limit: 1, Cursor: "9223372036854775807.00000000-0000-4000-8000-000000000001"},
		"cursor too long":       {Tenant: ten, Limit: 1, Cursor: "1." + strings.Repeat("a", 200)},
		"cursor with sql":       {Tenant: ten, Limit: 1, Cursor: "1;drop.table"},
	}
	for name, q := range cases {
		if _, err := s.Query(ctx, q); !errors.Is(err, audit.ErrInvalidQuery) {
			t.Errorf("%s: got %v, want ErrInvalidQuery", name, err)
		}
	}
	if _, err := s.Query(ctx, audit.Query{Tenant: ten, Limit: 1, Cursor: good}); err != nil {
		t.Errorf("a well formed cursor is refused: %v", err)
	}
	if _, err := s.Query(ctx, audit.Query{Tenant: ten, Limit: audit.MaxPageSize}); err != nil {
		t.Errorf("the maximal page size is refused: %v", err)
	}
}

// Ties on the timestamp are ordered by id, so a page boundary in the middle of
// a tie neither repeats nor skips an event, whatever the page size.
func TestPaginationIsStableAcrossTies(t *testing.T) {
	s := newStore(t)
	const n = 53
	for i := 0; i < n; i++ {
		// Five events per instant.
		at := base.Add(time.Duration(i/5) * time.Second)
		if err := s.Append(ctx, event(t, tenantAID, aliceID, at)); err != nil {
			t.Fatal(err)
		}
	}
	whole, err := s.Query(ctx, audit.Query{Tenant: mustTenant(t, tenantAID), Limit: audit.MaxPageSize})
	if err != nil || len(whole.Events) != n || whole.Next != "" {
		t.Fatalf("%v, %d events, next %q", err, len(whole.Events), whole.Next)
	}
	want := ids(whole.Events)
	sorted := append([]audit.Event(nil), whole.Events...)
	if !sort.SliceIsSorted(sorted, func(i, j int) bool {
		if !sorted[i].Time.Equal(sorted[j].Time) {
			return sorted[i].Time.After(sorted[j].Time)
		}
		return sorted[i].ID > sorted[j].ID
	}) {
		t.Fatal("not ordered by time then id, newest first")
	}

	for _, limit := range []int{1, 2, 3, 5, 7, 10, 52, 53, 54} {
		got := walk(t, s, audit.Query{Tenant: mustTenant(t, tenantAID), Limit: limit})
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("limit %d: pages differ from the whole result", limit)
		}
	}
}

// The order of ties is the store's own, not an accident of the index the planner
// picks: with indexes out of reach, a page boundary in a tie still neither
// repeats nor skips an event.
func TestTieOrderDoesNotDependOnThePlan(t *testing.T) {
	name, setup := newDatabase(t, 2)
	mustExec(t, setup, readMigration(t, "0027_audit.up.sql"))
	mustExec(t, setup, readMigration(t, "0046_audit_denial_aggregation.up.sql"))
	mustExec(t, setup, `ALTER DATABASE `+name+` SET enable_indexscan = off`)
	mustExec(t, setup, `ALTER DATABASE `+name+` SET enable_bitmapscan = off`)
	mustExec(t, setup, `ALTER DATABASE `+name+` SET enable_indexonlyscan = off`)
	db, err := sql.Open("pgx", dsn("postgres", pgPassword, name)) // new sessions carry the settings
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s, _ := pgstore.New(db)
	for i := 0; i < 60; i++ {
		e := event(t, tenantAID, aliceID, base)                                    // one instant for all
		e.ID = fmt.Sprintf("%08x-0000-4000-8000-%012d", (i*2654435761)%(1<<32), i) // not in id order
		if err := s.Append(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	var plan string
	_ = db.QueryRow(`SHOW enable_indexscan`).Scan(&plan)
	if plan != "off" {
		t.Fatalf("the planner setting did not apply: %q", plan)
	}

	got := walk(t, s, audit.Query{Tenant: mustTenant(t, tenantAID), Limit: 7})

	want := append([]string(nil), got...)
	sort.Sort(sort.Reverse(sort.StringSlice(want)))
	if len(got) != 60 || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%d events, not in id order within the tie:\n%v", len(got), got)
	}
}

func TestAnExactMultiplePageHasNoDanglingCursor(t *testing.T) {
	s := newStore(t)
	for i := 0; i < 6; i++ {
		_ = s.Append(ctx, event(t, tenantAID, aliceID, base.Add(time.Duration(i)*time.Second)))
	}
	q := audit.Query{Tenant: mustTenant(t, tenantAID), Limit: 3}
	p1, _ := s.Query(ctx, q)
	q.Cursor = p1.Next
	p2, err := s.Query(ctx, q)
	if err != nil || len(p2.Events) != 3 || p2.Next != "" {
		t.Fatalf("%v, %d events, next %q: the last full page must not announce another", err, len(p2.Events), p2.Next)
	}
}

// Events written while a reader pages never shift its position: the ones that
// were there when it started are all seen once, none is repeated, which an
// offset based page would get wrong as soon as a newer event arrives.
func TestPaginationHoldsWhileEventsAreAppended(t *testing.T) {
	s := newStore(t)
	const initial = 40
	for i := 0; i < initial; i++ {
		_ = s.Append(ctx, event(t, tenantAID, aliceID, base.Add(time.Duration(i)*time.Second)))
	}
	q := audit.Query{Tenant: mustTenant(t, tenantAID), Limit: 4}
	first, err := s.Query(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	got := ids(first.Events)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			// Newer than everything the reader started with.
			_ = s.Append(ctx, event(t, tenantAID, bobID, base.Add(time.Hour+time.Duration(i)*time.Millisecond)))
		}
	}()
	q.Cursor = first.Next
	for q.Cursor != "" {
		p, err := s.Query(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, ids(p.Events)...)
		q.Cursor = p.Next
	}
	close(stop)
	wg.Wait()

	seen := map[string]bool{}
	for _, id := range got {
		if seen[id] {
			t.Fatalf("%s repeated", id)
		}
		seen[id] = true
	}
	if len(got) != initial {
		t.Fatalf("saw %d of the %d events present at the start", len(got), initial)
	}
}

func TestFiltersCombineAndPage(t *testing.T) {
	s := newStore(t)
	put := func(actor string, op audit.Operation, out audit.Outcome, reason access.Reason, at time.Time) {
		e := event(t, tenantAID, actor, at)
		e.Operation, e.Outcome, e.Reason = op, out, reason
		if err := s.Append(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 12; i++ {
		at := base.Add(time.Duration(i) * time.Minute)
		put(aliceID, audit.Operation(access.ActionSessionRead), audit.OutcomeDeny, access.ReasonSessionPrivate, at)
		put(bobID, audit.OpAuditRead, audit.OutcomeAllow, access.ReasonAllowed, at)
		put(bobID, audit.Operation(access.ActionSessionRead), audit.OutcomeAllow, access.ReasonAllowed, at)
	}
	count := func(q audit.Query) int {
		q.Tenant, q.Limit = mustTenant(t, tenantAID), 5
		return len(walk(t, s, q))
	}
	for name, c := range map[string]struct {
		q    audit.Query
		want int
	}{
		"actor":                  {audit.Query{Actor: mustUser(t, bobID)}, 24},
		"actor and operation":    {audit.Query{Actor: mustUser(t, bobID), Operation: audit.OpAuditRead}, 12},
		"outcome":                {audit.Query{Outcome: audit.OutcomeDeny}, 12},
		"operation and outcome":  {audit.Query{Operation: audit.Operation(access.ActionSessionRead), Outcome: audit.OutcomeAllow}, 12},
		"window":                 {audit.Query{Since: base.Add(2 * time.Minute), Until: base.Add(5 * time.Minute)}, 9},
		"window and actor":       {audit.Query{Since: base.Add(2 * time.Minute), Until: base.Add(5 * time.Minute), Actor: mustUser(t, aliceID)}, 3},
		"actor absent":           {audit.Query{Actor: mustUser(t, carolID)}, 0},
		"since after everything": {audit.Query{Since: base.Add(time.Hour * 24)}, 0},
	} {
		if got := count(c.q); got != c.want {
			t.Errorf("%s: %d events, want %d", name, got, c.want)
		}
	}
}

// The reader's usual question, the newest events of one tenant, can be read
// straight from the index in page order, with no sort. The planner is left to
// pick the cheapest plan; this checks that the index makes the ordered one
// possible, the way a large journal needs it.
func TestTheTenantIndexServesThePageOrderWithoutASort(t *testing.T) {
	_, db := newStoreDB(t)
	mustExec(t, db, `INSERT INTO audit_events (id, occurred_at, tenant_id, actor_id, correlation_id, operation, outcome, reason, resource_type)
		SELECT gen_random_uuid(), now() - g * interval '1 second', CASE WHEN g % 2 = 0 THEN $1::uuid ELSE $2::uuid END, $3::uuid,
		       $4, 'session.read', 'deny', 'session_private', 'session'
		FROM generate_series(1, 2000) g`, tenantAID, tenantBID, aliceID, corrHex)
	mustExec(t, db, `ANALYZE audit_events`)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, setting := range []string{"enable_sort", "enable_incremental_sort", "enable_seqscan", "enable_bitmapscan"} {
		if _, err := tx.Exec("SET LOCAL " + setting + " = off"); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := tx.Query(`EXPLAIN SELECT id FROM audit_events WHERE tenant_id = $1::uuid ORDER BY occurred_at DESC, id DESC LIMIT 101`, tenantAID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var l string
		_ = rows.Scan(&l)
		plan.WriteString(l + "\n")
	}
	if strings.Contains(plan.String(), "Sort") || !strings.Contains(plan.String(), "audit_events_tenant_time_idx") {
		t.Fatalf("the page is not read in index order:\n%s", plan.String())
	}
}
