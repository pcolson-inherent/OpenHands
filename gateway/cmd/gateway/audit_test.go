package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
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
