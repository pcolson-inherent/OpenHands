package main

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestManagedSpacesFollowSessionAndCreationPolicy(t *testing.T) {
	db, p := newDatabase(t, true), newFakeProvider(t)
	g := startGateway(t, gatewayOptions{provider: p, db: db, configure: func(env map[string]string) {
		env["GATEWAY_GROUP_CREATORS"] = `[["` + p.issuer() + `","user-1"]]`
	}})
	a, b := g.browser(), g.browser()
	if resp, _ := g.do(a, "GET", "/v1/tenants", nil); resp.StatusCode != 401 {
		t.Fatalf("anonymous status %d", resp.StatusCode)
	}
	g.login(a)
	p.loginAs("user-2")
	g.login(b)
	check := func(c *http.Client, creator bool) string {
		t.Helper()
		resp, body := g.do(c, "GET", "/v1/tenants", nil)
		var result struct {
			Tenants   []struct{ ID, Kind, Role string }
			CanCreate bool `json:"can_create_group"`
		}
		if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" || json.Unmarshal([]byte(body), &result) != nil || len(result.Tenants) != 1 || result.CanCreate != creator {
			t.Fatalf("spaces = %d %s", resp.StatusCode, body)
		}
		space := result.Tenants[0]
		if space.Kind != "personal" || space.Role != "owner" || space.ID == "" {
			t.Fatal("missing personal space")
		}
		return space.ID
	}
	first := check(a, true)
	if check(b, false) == first || check(a, true) != first {
		t.Fatal("spaces crossed sessions")
	}
	resp, body := g.do(a, "GET", "/v1/openapi.json", nil)
	var doc struct {
		Paths map[string]map[string]struct{ Responses map[string]json.RawMessage }
	}
	if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &doc) != nil {
		t.Fatal("invalid contract")
	}
	for _, code := range []string{"200", "401", "503"} {
		if doc.Paths["/v1/tenants"]["get"].Responses[code] == nil {
			t.Fatalf("missing response %s", code)
		}
	}
}
