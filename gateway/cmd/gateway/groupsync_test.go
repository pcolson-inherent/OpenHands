package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestVerifiedGroupLoginAndRenewal(t *testing.T) {
	db, p := newDatabase(t, true), newFakeProvider(t)
	if _, err := db.DB.Exec(readMigration(t, "0011_group_sync.up.sql")); err != nil {
		t.Fatal(err)
	}
	var team string
	if err := db.DB.QueryRow(`WITH account AS (INSERT INTO users DEFAULT VALUES RETURNING id),
 ref AS (INSERT INTO external_references(user_id,issuer,subject) SELECT id,$1,'owner' FROM account RETURNING user_id),
 team AS (INSERT INTO tenants(kind,name) VALUES ('group','Synced') RETURNING id)
 INSERT INTO memberships(tenant_id,user_id,role) SELECT team.id,ref.user_id,'owner' FROM team,ref RETURNING tenant_id`, p.issuer()).Scan(&team); err != nil {
		t.Fatal(err)
	}
	g := startGateway(t, gatewayOptions{provider: p, db: db, configure: func(env map[string]string) {
		env["GATEWAY_GROUP_MAPPINGS"] = `[["` + p.issuer() + `","/team-a","` + team + `","admin"]]`
	}})
	c := g.browser()
	for i := 0; i < 2; i++ {
		before := time.Now()
		g.login(c)
		g.csrf(c)
		var expiry time.Time
		if err := db.DB.QueryRow("SELECT expires_at FROM synced_memberships WHERE tenant_id=$1 AND role='admin'", team).Scan(&expiry); err != nil {
			t.Fatal(err)
		}
		if expiry.Before(before.Add(14*time.Minute)) || expiry.After(time.Now().Add(15*time.Minute)) {
			t.Fatalf("invalid expiry %s", expiry)
		}
	}
	path := "/v1/tenants/" + team + "/members"
	resp, body := g.do(c, "GET", path, nil)
	var list struct {
		Members []struct {
			Current    bool
			Role       string
			SyncedRole string  `json:"synced_role"`
			ManualRole *string `json:"manual_role"`
		}
	}
	if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list.Members) != 2 {
		t.Fatalf("synced admin list status %d, members %d", resp.StatusCode, len(list.Members))
	}
	current := list.Members[1]
	if !current.Current || current.Role != "admin" || current.SyncedRole != "admin" || current.ManualRole != nil {
		t.Fatal("incorrect membership provenance")
	}
	rename := func(token, name string, want int) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPatch, g.origin+"/v1/groups/"+team, strings.NewReader(`{"name":"`+name+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", g.origin)
		req.Header.Set("X-CSRF-Token", token)
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("group rename = %d, want %d", res.StatusCode, want)
		}
	}
	checkAccess := func(wantRole string, wantCatalog int) {
		t.Helper()
		res, raw := g.do(c, "GET", "/v1/tenants", nil)
		var payload struct{ Tenants []struct{ ID, Role string } }
		if res.StatusCode != 200 || json.Unmarshal([]byte(raw), &payload) != nil {
			t.Fatalf("space list status %d", res.StatusCode)
		}
		role := ""
		for _, space := range payload.Tenants {
			if space.ID == team {
				role = space.Role
			}
		}
		if role != wantRole {
			t.Errorf("group role %q, want %q", role, wantRole)
		}
		res, _ = g.do(c, "GET", "/v1/tenants/"+team+"/agents", nil)
		if res.StatusCode != wantCatalog {
			t.Errorf("catalog status %d, want %d", res.StatusCode, wantCatalog)
		}
	}
	// Authorized users reach the unavailable kagent adapter. Others stop at the tenant check.
	checkAccess("admin", 503)
	rename("", "No CSRF", 403)
	rename(g.csrf(c), "Renamed", 200)
	if _, err := db.DB.Exec("UPDATE synced_memberships SET expires_at=now() WHERE tenant_id=$1", team); err != nil {
		t.Fatal(err)
	}
	rename(g.csrf(c), "Expired", 404)
	checkAccess("", 403)
	if db.count(t, "SELECT count(*) FROM tenants WHERE id=$1 AND name='Renamed'", team) != 1 {
		t.Fatal("expired grant changed group")
	}
	g.login(c)
	if _, err := db.DB.Exec(`INSERT INTO memberships(tenant_id,user_id,role) SELECT $1,user_id,'reader' FROM synced_memberships WHERE tenant_id=$1`, team); err != nil {
		t.Fatal(err)
	}
	p.loginAs("user-1", "/unmapped")
	g.login(c)
	g.csrf(c)
	if resp, _ := g.do(c, "GET", path, nil); resp.StatusCode != 403 {
		t.Fatalf("list after losing admin = %d", resp.StatusCode)
	}
	checkAccess("reader", 503)
	if db.count(t, "SELECT count(*) FROM synced_memberships") != 0 || db.count(t, "SELECT count(*) FROM memberships WHERE tenant_id=$1 AND role='reader'", team) != 1 {
		t.Fatal("renewal must revoke only synced grants")
	}
	if _, err := db.DB.Exec("DROP VIEW effective_memberships; DROP TABLE synced_memberships"); err != nil {
		t.Fatal(err)
	}
	fresh := g.browser()
	g.login(fresh)
	if g.sessionCookie(fresh) != nil {
		t.Fatal("session issued on sync failure")
	}
	g.assertNoSecretInLogs()
}
