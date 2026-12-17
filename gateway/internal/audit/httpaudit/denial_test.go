package httpaudit_test

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// Refused reads are bounded: one event per account, tenant and reason in a
// window, and a count that the journal itself shows to its administrators.

// sameAnswer compares two answers with its request id blanked, so two answers compare.
func sameAnswer(a, b response, idA, idB string) bool {
	norm := func(r response, id string) string {
		return strings.ReplaceAll(string(r.body), id, "") + "|" + r.header.Get("Content-Type") + "|" + http.StatusText(r.status)
	}
	return a.status == b.status && norm(a, idA) == norm(b, idB)
}

func TestABurstOfRefusedReadsIsBoundedAndCountedExactly(t *testing.T) {
	e := newEnv(t)
	e.world()
	const n = 120
	var wg sync.WaitGroup
	statuses := make([]int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); statuses[i] = e.get(path(tenantA, "limit=5"), carol).status }()
	}
	wg.Wait()
	for i, s := range statuses {
		if s != http.StatusForbidden {
			t.Fatalf("request %d: %d, want 403", i, s)
		}
	}
	if got := len(e.journal(tenantA)); got != 1 {
		t.Fatalf("a burst of %d refusals wrote %d events, want 1", n, got)
	}
	if got := e.refusals(tenantA); got != n {
		t.Fatalf("refusals written or counted = %d, want %d", got, n)
	}
	if s := e.metrics.Snapshot(); s.DenialsRecorded != 1 || s.DenialsAggregated != n-1 || s.WriteFailuresDeny != 0 || s.WriteFailuresAllow != 0 {
		t.Fatalf("metrics = %+v", s)
	}

	// The administrator verifies the count through the route itself.
	l := e.list(e.get(path(tenantA, "operation=audit.read&outcome=deny&actor="+carol), bob))
	var denied []eventJSON
	for _, ev := range l.Events {
		if ev.Outcome == "deny" {
			denied = append(denied, ev)
		}
	}
	if len(denied) != 1 || 1+denied[0].RepeatCount != n || denied[0].LastRepeatAt == "" {
		t.Fatalf("denied events = %+v, want one with repeat_count %d", denied, n-1)
	}
	if _, err := time.Parse(time.RFC3339Nano, denied[0].LastRepeatAt); err != nil {
		t.Fatalf("last_repeat_at: %v", err)
	}
	// Allowed reads (bob's) never carry a count.
	for _, ev := range e.list(e.get(path(tenantA, "outcome=allow"), bob)).Events {
		if ev.RepeatCount != 0 || ev.LastRepeatAt != "" {
			t.Fatalf("an allowed event carries a count: %+v", ev)
		}
	}
}

func TestOneAccountsRefusalsDoNotDepriveOthersOfTheirTrace(t *testing.T) {
	e := newEnv(t)
	e.world()
	for i := 0; i < 40; i++ {
		if r := e.get(path(tenantA, ""), carol); r.status != 403 {
			t.Fatal(r.status)
		}
	}
	// Another account of the same tenant, the same account in another tenant,
	// and a stranger: each still gets the trace of its first refusal.
	for _, c := range []struct{ tenant, as string }{{tenantA, dave}, {tenantB, carol}, {tenantA, erin}} {
		before := e.refusals(c.tenant)
		eventsBefore := len(e.journal(c.tenant))
		if r := e.get(path(c.tenant, ""), c.as); r.status != 403 {
			t.Fatalf("%v: %d", c, r.status)
		}
		if len(e.journal(c.tenant)) != eventsBefore+1 || e.refusals(c.tenant) != before+1 {
			t.Errorf("%v: the first refusal of this account was not written", c)
		}
	}
}

func TestAnotherWindowWritesAnotherFirstRefusal(t *testing.T) {
	e := newEnv(t, func(o *options) { o.window = time.Minute })
	e.world()
	e.get(path(tenantA, ""), carol)
	e.get(path(tenantA, ""), carol)
	e.clock.advance(2 * time.Minute)
	e.get(path(tenantA, ""), carol)
	if got := len(e.journal(tenantA)); got != 2 {
		t.Fatalf("events = %d, want one per window", got)
	}
	if got := e.refusals(tenantA); got != 3 {
		t.Fatalf("refusals = %d, want 3", got)
	}
}

// The answer to a refusal does not depend on the journal, on the tenant being
// unknown, or on the refusal being the first or the hundredth.
func TestTheRefusalIsTheSameWhateverHappensToTheJournal(t *testing.T) {
	e := newEnv(t)
	e.world()
	ask := func(tenant, as string) (response, string) {
		r := e.get(path(tenant, ""), as)
		if r.status != http.StatusForbidden {
			t.Fatalf("%s as %s: %d %s", tenant, as, r.status, r.body)
		}
		return r, e.problem(r).RequestID
	}
	ref, refID := ask(tenantA, carol) // a first, written refusal
	for name, c := range map[string]struct{ tenant, as string }{
		"repeated, counted": {tenantA, carol},
		"unknown tenant":    {ghostT, carol},
		"another group":     {tenantB, carol},
		"personal space":    {tenantP, bob},
		"outsider, new key": {tenantA, erin},
		"reader":            {tenantA, dave},
	} {
		got, id := ask(c.tenant, c.as)
		if !sameAnswer(ref, got, refID, id) {
			t.Errorf("%s: the answer differs:\n%s\n%s", name, ref.body, got.body)
		}
	}

	// The journal is down for writes: counters and events.
	for _, outage := range []struct{ name, stmt string }{
		{"counters not writable", `REVOKE UPDATE ON audit_denial_windows FROM ` + e.dbRole},
		{"events not writable", `REVOKE INSERT ON audit_events FROM ` + e.dbRole},
		{"counters gone", `ALTER TABLE audit_denial_windows RENAME TO audit_denial_windows_gone`},
	} {
		name, stmt := outage.name, outage.stmt
		mustExec(t, e.admin, stmt)
		for _, c := range []struct{ tenant, as string }{{tenantA, carol}, {ghostT, carol}, {tenantA, erin}} {
			got, id := ask(c.tenant, c.as)
			if !sameAnswer(ref, got, refID, id) {
				t.Errorf("%s (%s as %s): the answer differs:\n%s\n%s", name, c.tenant, c.as, ref.body, got.body)
			}
		}
	}
	s := e.metrics.Snapshot()
	if s.WriteFailuresDeny == 0 {
		t.Fatalf("metrics = %+v: failed writes were not counted", s)
	}
	if s.DenialsAggregated != 1 || s.DenialsRecorded == 0 {
		t.Fatalf("metrics = %+v: refusals counted while the journal was up must stay what they were", s)
	}
}

// A journal that cannot be written yields failed writes, not aggregated
// refusals, and the other way round.
func TestFailedWritesAndAggregatedRefusalsAreDistinctMetrics(t *testing.T) {
	e := newEnv(t)
	e.world()
	for i := 0; i < 5; i++ {
		e.get(path(tenantA, ""), carol)
	}
	if s := e.metrics.Snapshot(); s.DenialsRecorded != 1 || s.DenialsAggregated != 4 || s.WriteFailuresDeny != 0 {
		t.Fatalf("while the journal works: %+v", s)
	}
	mustExec(t, e.admin, `REVOKE UPDATE ON audit_denial_windows FROM `+e.dbRole)
	for i := 0; i < 3; i++ {
		e.get(path(tenantA, ""), carol)
	}
	if s := e.metrics.Snapshot(); s.DenialsRecorded != 1 || s.DenialsAggregated != 4 || s.WriteFailuresDeny != 3 {
		t.Fatalf("while it cannot be written: %+v", s)
	}
	// An authorized read that cannot be traced is a failed write of an allowed
	// event, and a 503 as before.
	mustExec(t, e.admin, `REVOKE INSERT ON audit_events FROM `+e.dbRole)
	if r := e.get(path(tenantA, ""), bob); r.status != 503 {
		t.Fatalf("status = %d", r.status)
	}
	if s := e.metrics.Snapshot(); s.WriteFailuresAllow != 1 {
		t.Fatalf("metrics = %+v", s)
	}
}

// Authorized reads keep one trace each.
func TestAuthorizedReadsKeepAnIndividualTrace(t *testing.T) {
	e := newEnv(t)
	e.world()
	for i := 0; i < 10; i++ {
		if r := e.get(path(tenantA, "limit=1"), bob); r.status != 200 {
			t.Fatal(r.status)
		}
	}
	n := 0
	for _, s := range e.journal(tenantA) {
		if s.Op == "audit.read" && s.Outcome == "allow" && s.Actor == bob {
			n++
		}
	}
	if n != 10 {
		t.Fatalf("authorized reads traced = %d, want 10", n)
	}
}
