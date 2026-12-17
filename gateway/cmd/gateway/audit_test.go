package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
)

func TestManagedAuditIsolation(t *testing.T) {
	db, p := newDatabase(t, true), newFakeProvider(t)
	if _, err := db.DB.Exec(readMigration(t, "0011_group_sync.up.sql")); err != nil {
		t.Fatal(err)
	}
	g := startGateway(t, gatewayOptions{provider: p, db: db, configure: func(env map[string]string) {
		env["GATEWAY_GROUP_MAPPINGS"] = "[]"
		env["GATEWAY_AUDIT_RETENTION_DAYS"] = "90"
	}})
	a, b := g.browser(), g.browser()
	g.login(a)
	p.loginAs("user-2")
	g.login(b)
	team := func(subject string) string {
		t.Helper()
		var id string
		if err := db.DB.QueryRow(`WITH team AS (INSERT INTO tenants(kind,name) VALUES ('group','Audit') RETURNING id)
 INSERT INTO memberships(tenant_id,user_id,role) SELECT team.id,user_id,'owner' FROM team,external_references WHERE subject=$1 RETURNING tenant_id`, subject).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	first, second := team("user-1"), team("user-2")
	read := func(c *http.Client, id string, want int) string {
		t.Helper()
		resp, body := g.do(c, "GET", "/v1/tenants/"+id+"/audit", nil)
		if resp.StatusCode != want || strings.Contains(body, "user-1") || strings.Contains(body, "user-2") {
			t.Fatalf("status %d, want %d or sensitive response", resp.StatusCode, want)
		}
		return body
	}
	read(g.browser(), first, 401)
	read(b, first, 403)
	body := read(a, first, 200)
	var page struct {
		Tenant string `json:"tenant_id"`
		Days   int    `json:"retention_days"`
		Events []struct{ Operation, Outcome string }
	}
	if json.Unmarshal([]byte(body), &page) != nil || page.Tenant != first || page.Days != 90 {
		t.Fatal("incorrect audit tenant or retention")
	}
	denied := false
	for _, e := range page.Events {
		if e.Operation == "audit.read" && e.Outcome == "deny" {
			denied = true
		}
	}
	if !denied || strings.Contains(read(b, second, 200), first) {
		t.Fatal("denial missing or leaked to other tenant")
	}
	if _, err := db.DB.Exec(`INSERT INTO synced_memberships(tenant_id,user_id,role,expires_at)
 SELECT $1,user_id,'admin',now()+interval '10 minutes' FROM external_references WHERE subject='user-2'`, first); err != nil {
		t.Fatal(err)
	}
	read(b, first, 200)
	if _, err := db.DB.Exec("UPDATE synced_memberships SET expires_at=now() WHERE tenant_id=$1", first); err != nil {
		t.Fatal(err)
	}
	read(b, first, 403)
	if _, err := db.DB.Exec("UPDATE tenants SET archived_at=now() WHERE id=$1", first); err != nil {
		t.Fatal(err)
	}
	read(a, first, 403)
	resp, spec := g.do(a, "GET", "/v1/openapi.json", nil)
	var doc struct {
		Paths map[string]map[string]struct{ Responses map[string]json.RawMessage }
	}
	if resp.StatusCode != 200 || json.Unmarshal([]byte(spec), &doc) != nil {
		t.Fatal("invalid contract")
	}
	for _, code := range []string{"200", "400", "401", "403", "503"} {
		if doc.Paths["/v1/tenants/{tenant_id}/audit"]["get"].Responses[code] == nil {
			t.Fatalf("missing response %s", code)
		}
	}
}

// Through the whole managed stack: a burst of refused reads by one account is
// one event and an exact count, the refusal is the same bytes for a group, a
// stranger's group and a tenant that does not exist, and the group's own
// administrator verifies the count in the journal.
func TestManagedRepeatedRefusedAuditReadsAreBoundedAndCounted(t *testing.T) {
	db, p := newDatabase(t, true), newFakeProvider(t)
	g := startGateway(t, gatewayOptions{provider: p, db: db, configure: func(env map[string]string) {
		env["GATEWAY_AUDIT_RETENTION_DAYS"] = "90"
	}})
	owner, stranger := g.browser(), g.browser()
	g.login(owner)
	p.loginAs("user-2")
	g.login(stranger)
	var team string
	if err := db.DB.QueryRow(`WITH team AS (INSERT INTO tenants(kind,name) VALUES ('group','Audit') RETURNING id)
 INSERT INTO memberships(tenant_id,user_id,role) SELECT team.id,user_id,'owner' FROM team,external_references WHERE subject='user-1' RETURNING tenant_id`).Scan(&team); err != nil {
		t.Fatal(err)
	}
	const ghost = "12121212-3434-4565-8787-989898989898"
	type answer struct {
		status int
		body   string
	}
	ask := func(c *http.Client, id string) answer {
		resp, body := g.do(c, "GET", "/v1/tenants/"+id+"/audit", nil)
		var p struct {
			RequestID string `json:"request_id"`
		}
		if json.Unmarshal([]byte(body), &p) == nil && p.RequestID != "" {
			body = strings.ReplaceAll(body, p.RequestID, "")
		}
		return answer{resp.StatusCode, body}
	}

	const n = 25
	answers := make([]answer, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); answers[i] = ask(stranger, team) }()
	}
	wg.Wait()
	for i, a := range answers {
		if a != answers[0] || a.status != http.StatusForbidden {
			t.Fatalf("answer %d = %+v, want the same 403 as the first %+v", i, a, answers[0])
		}
	}
	if got := ask(stranger, ghost); got != answers[0] {
		t.Fatalf("an unknown tenant answers differently: %+v vs %+v", got, answers[0])
	}

	if got := db.count(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND outcome = 'deny'`, team); got != 1 {
		t.Fatalf("%d refusal events for %d refused reads, want 1", got, n)
	}
	if got := db.count(t, `SELECT occurrences FROM audit_denial_windows WHERE tenant_id = $1`, team); got != n {
		t.Fatalf("occurrences = %d, want %d", got, n)
	}

	_, body := g.do(owner, "GET", "/v1/tenants/"+team+"/audit?outcome=deny", nil)
	var page struct {
		Events []struct {
			Outcome     string `json:"outcome"`
			RepeatCount int64  `json:"repeat_count"`
		} `json:"events"`
	}
	if err := json.Unmarshal([]byte(body), &page); err != nil || len(page.Events) != 1 || page.Events[0].RepeatCount != n-1 {
		t.Fatalf("the administrator reads %s (%v), want one refusal with repeat_count %d", body, err, n-1)
	}
}

func TestAuditCountersAreLoggedOnlyWhenTheyChange(t *testing.T) {
	var out bytes.Buffer
	m := &managedStack{logger: slog.New(slog.NewTextHandler(&out, nil))}
	m.logAuditCounters()
	if out.Len() != 0 {
		t.Fatalf("an idle journal logged %q", out.String())
	}
	m.auditCounts.DenialRecorded()
	m.auditCounts.DenialAggregated()
	m.auditCounts.DenialAggregated()
	m.logAuditCounters()
	m.logAuditCounters()
	line := out.String()
	if strings.Count(line, "audit journal counters") != 1 || !strings.Contains(line, "denials_recorded=1") ||
		!strings.Contains(line, "denials_aggregated=2") || !strings.Contains(line, "write_failures_deny=0") || !strings.Contains(line, "level=INFO") {
		t.Fatalf("log = %q", line)
	}

	out.Reset()
	m.auditCounts.WriteFailed(audit.OutcomeDeny)
	m.logAuditCounters()
	if line := out.String(); !strings.Contains(line, "level=WARN") || !strings.Contains(line, "write_failures_deny=1") || !strings.Contains(line, "write_failures_allow=0") {
		t.Fatalf("a failed write must be visible apart from the folded refusals: %q", line)
	}
}
