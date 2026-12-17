package main

import (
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
		env["GATEWAY_GROUP_MAPPINGS"] = `[["` + p.issuer() + `","/team-a","` + team + `","member"]]`
	}})
	c := g.browser()
	for i := 0; i < 2; i++ {
		before := time.Now()
		g.login(c)
		g.csrf(c)
		var expiry time.Time
		if err := db.DB.QueryRow("SELECT expires_at FROM synced_memberships WHERE tenant_id=$1 AND role='member'", team).Scan(&expiry); err != nil {
			t.Fatal(err)
		}
		if expiry.Before(before.Add(14*time.Minute)) || expiry.After(time.Now().Add(15*time.Minute)) {
			t.Fatalf("invalid expiry %s", expiry)
		}
	}
	if _, err := db.DB.Exec(`INSERT INTO memberships(tenant_id,user_id,role) SELECT $1,user_id,'reader' FROM synced_memberships WHERE tenant_id=$1`, team); err != nil {
		t.Fatal(err)
	}
	p.loginAs("user-1", "/unmapped")
	g.login(c)
	g.csrf(c)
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
