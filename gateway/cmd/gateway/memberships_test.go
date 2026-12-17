package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestManagedMembershipLifecycle(t *testing.T) {
	db, provider := newDatabase(t, true), newFakeProvider(t)
	g := startGateway(t, gatewayOptions{provider: provider, db: db})
	owner, other := g.browser(), g.browser()
	g.login(owner)
	provider.loginAs("user-2")
	g.login(other)
	ownerToken, otherToken := g.csrf(owner), g.csrf(other)
	var group, user string
	err := db.DB.QueryRow(`WITH created AS (
 INSERT INTO tenants(kind,name) VALUES ('group','Team') RETURNING id
 ), assigned AS (
 INSERT INTO memberships(tenant_id,user_id,role)
 SELECT created.id,r.user_id,'owner' FROM created,external_references r WHERE r.subject='user-1'
 RETURNING tenant_id)
 SELECT assigned.tenant_id,r.user_id FROM assigned,external_references r WHERE r.subject='user-2'`).Scan(&group, &user)
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]struct {
			Responses map[string]json.RawMessage `json:"responses"`
		} `json:"paths"`
	}
	resp, body := g.do(owner, "GET", "/v1/openapi.json", nil)
	if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &spec) != nil {
		t.Fatal("missing OpenAPI document")
	}
	call := func(c *http.Client, token, method, path, body string, want int) {
		t.Helper()
		req, err := http.NewRequest(method, g.origin+"/v1/tenants/"+group+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", g.origin)
		req.Header.Set("X-CSRF-Token", token)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		pattern := "/v1/tenants/{tenant_id}" + strings.Replace(path, user, "{user_id}", 1)
		if spec.Paths[pattern][strings.ToLower(method)].Responses[strconv.Itoa(resp.StatusCode)] == nil {
			t.Errorf("undocumented response %s %s %d", method, pattern, resp.StatusCode)
		}
		if resp.StatusCode != want {
			t.Fatalf("%s %s = %d, want %d", method, path, resp.StatusCode, want)
		}
	}
	add := `{"user_id":"` + user + `","role":"reader"}`
	call(g.browser(), "", "POST", "/members", add, 401)
	call(owner, "", "POST", "/members", add, 403)
	call(owner, ownerToken, "POST", "/members", add, 201)
	call(other, otherToken, "PATCH", "/members/"+user, `{"role":"admin"}`, 403)
	call(owner, ownerToken, "DELETE", "/members/"+user, "", 204)
	call(owner, ownerToken, "POST", "/members", add, 201)
	call(owner, ownerToken, "PATCH", "/members/"+user, `{"role":"member"}`, 200)
	call(owner, ownerToken, "POST", "/ownership-transfer", `{"user_id":"`+user+`"}`, 200)
	call(owner, ownerToken, "POST", "/leave", "", 204)
	if db.count(t, `SELECT count(*) FROM memberships WHERE tenant_id=$1 AND user_id=$2 AND role='owner'`, group, user) != 1 {
		t.Fatal("missing new owner")
	}
	call(owner, ownerToken, "DELETE", "/members/"+user, "", 403)
	if db.count(t, `SELECT count(*) FROM external_references r
 JOIN tenants t ON t.personal_owner_user_id=r.user_id
 JOIN memberships m ON m.tenant_id=t.id AND m.user_id=r.user_id
 WHERE r.subject='user-1' AND t.kind='personal' AND m.role='owner'`) != 1 {
		t.Fatal("leaving group removed personal ownership")
	}
	if db.count(t, `SELECT count(*) FROM audit_events WHERE tenant_id=$1 AND operation='membership.change_role' AND outcome='deny' AND actor_id=$2`, group, user) != 1 {
		t.Error("missing denied role escalation")
	}
	if db.count(t, `SELECT count(*) FROM audit_events WHERE tenant_id=$1 AND operation='membership.change_role' AND outcome='allow' AND previous_role='reader' AND new_role='member'`, group) != 1 {
		t.Error("missing role change")
	}
	if _, err := db.DB.Exec("DROP TABLE audit_events"); err != nil {
		t.Fatal(err)
	}
	var formerOwner string
	if err := db.DB.QueryRow("SELECT user_id FROM external_references WHERE subject='user-1'").Scan(&formerOwner); err != nil {
		t.Fatal(err)
	}
	call(other, otherToken, "POST", "/members", `{"user_id":"`+formerOwner+`","role":"reader"}`, 503)
	if db.count(t, "SELECT count(*) FROM memberships WHERE tenant_id=$1", group) != 1 {
		t.Error("membership changed without audit")
	}
	g.assertNoSecretInLogs()
}
