package main

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Run against a managed production build, a disposable database and the TLS test issuer.
func TestCanvasSpaceSelection(t *testing.T) {
	if os.Getenv("GATEWAY_CANVAS_E2E") != "1" {
		t.Skip("requires a managed Canvas build and Playwright Chromium")
	}
	const build = "../../../build"
	if _, err := os.Stat(build + "/index.html"); err != nil {
		t.Fatal(err)
	}
	db, p := newDatabase(t, true), newFakeProvider(t)
	files := http.FileServer(http.Dir(build))
	canvas := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only the test server controls the identity issued on the next login.
		if r.Method == http.MethodPost && r.URL.Path == "/test-next-account" {
			p.loginAs("user-2")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/spaces/") {
			http.ServeFile(w, r, build+"/index.html")
			return
		}
		files.ServeHTTP(w, r)
	})
	g := startGateway(t, gatewayOptions{db: db, provider: p, canvas: canvas, configure: func(env map[string]string) {
		env["GATEWAY_GROUP_CREATORS"] = `[["` + p.issuer() + `","user-1"]]`
	}})
	g.login(g.browser())
	var team, peer string
	err := db.DB.QueryRow(`WITH account AS (INSERT INTO users DEFAULT VALUES RETURNING id),
 owner AS (INSERT INTO external_references(user_id,issuer,subject) SELECT id,$1,'team-owner' FROM account RETURNING user_id),
 team AS (INSERT INTO tenants(kind,name) VALUES ('group','Platform') RETURNING id),
 added AS (INSERT INTO memberships(tenant_id,user_id,role)
 SELECT team.id,owner.user_id,'owner' FROM team,owner
 UNION ALL SELECT team.id,r.user_id,'reader' FROM team,external_references r WHERE r.subject='user-1')
 SELECT team.id,owner.user_id FROM team,owner`, p.issuer()).Scan(&team, &peer)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "canvas-browser.mjs", g.origin, p.issuer(), team, peer)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
}
