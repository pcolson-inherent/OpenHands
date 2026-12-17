package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// dbCanary is the password of every DSN below. It must never be echoed.
const dbCanary = "db-password-canary"

// countingServer accepts and closes TCP connections, so a test can prove the
// gateway did, or did not, try to reach the database.
func countingServer(t *testing.T) (addr string, attempts *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	attempts = &atomic.Int64{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			attempts.Add(1)
			c.Close()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), attempts
}

func completeEnv(dsn string) map[string]string {
	return map[string]string{
		"GATEWAY_KAGENT_URL":             "http://kagent.internal:8083",
		"GATEWAY_LISTEN_ADDR":            "127.0.0.1:0",
		"GATEWAY_AUTH_ENABLED":           "true",
		"GATEWAY_OIDC_ISSUER_URL":        "https://sso.example/realms/openhands",
		"GATEWAY_OIDC_CLIENT_ID":         testClientID,
		"GATEWAY_OIDC_CLIENT_SECRET":     testClientSecret,
		"GATEWAY_PUBLIC_ORIGIN":          "https://canvas.example",
		"GATEWAY_ACCOUNT_POLICY":         "personal",
		"GATEWAY_DATABASE_URL":           dsn,
		"GATEWAY_SESSION_KEY":            base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)),
		"GATEWAY_MAX_SESSIONS":           "100",
		"GATEWAY_MAX_LOGIN_TRANSACTIONS": "100",
	}
}

// runRefused runs the gateway and requires it to return an error without ever
// calling onListening, then checks that no secret reached the error or logs.
func runRefused(t *testing.T, env map[string]string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var stderr syncBuffer
	var listened atomic.Bool
	err := runWith(ctx, func(k string) string { return env[k] }, &stderr, func(net.Addr) { listened.Store(true) }, overrides{})
	if err == nil {
		t.Fatal("the gateway started with an unusable configuration")
	}
	if ctx.Err() != nil {
		t.Fatal("the gateway blocked instead of refusing to start")
	}
	if listened.Load() {
		t.Fatal("a listener was opened before the configuration was usable")
	}
	rendered := err.Error() + stderr.String()
	for _, secret := range []string{dbCanary, testClientSecret, env["GATEWAY_SESSION_KEY"], string(bytes.Repeat([]byte{9}, 32))} {
		if secret != "" && strings.Contains(rendered, secret) {
			t.Errorf("the refusal leaks a secret: %s", rendered)
		}
	}
	return stderr.String(), err
}

func TestManagedStartupRefusesIncompleteConfigurationBeforeAnyListenerOrDatabaseAccess(t *testing.T) {
	addr, attempts := countingServer(t)
	dsn := "postgres://gateway:" + dbCanary + "@" + addr + "/gateway?sslmode=disable"

	cases := map[string]func(env map[string]string){
		"short audit retention": func(e map[string]string) { e["GATEWAY_AUDIT_RETENTION_DAYS"] = "29" },
		"no issuer":             func(e map[string]string) { delete(e, "GATEWAY_OIDC_ISSUER_URL") },
		"plain http issuer":     func(e map[string]string) { e["GATEWAY_OIDC_ISSUER_URL"] = "http://sso.example/realms/x" },
		"no client id":          func(e map[string]string) { delete(e, "GATEWAY_OIDC_CLIENT_ID") },
		"no public origin":      func(e map[string]string) { delete(e, "GATEWAY_PUBLIC_ORIGIN") },
		"plain http origin":     func(e map[string]string) { e["GATEWAY_PUBLIC_ORIGIN"] = "http://canvas.example" },
		"no policy":             func(e map[string]string) { delete(e, "GATEWAY_ACCOUNT_POLICY") },
		"unknown policy":        func(e map[string]string) { e["GATEWAY_ACCOUNT_POLICY"] = "all" },
		"no database":           func(e map[string]string) { delete(e, "GATEWAY_DATABASE_URL") },
		"unparseable database": func(e map[string]string) {
			e["GATEWAY_DATABASE_URL"] = "postgres://gateway:" + dbCanary + "@db.internal:notaport/gateway"
		},
		"no session key": func(e map[string]string) { delete(e, "GATEWAY_SESSION_KEY") },
		"short session key": func(e map[string]string) {
			e["GATEWAY_SESSION_KEY"] = base64.StdEncoding.EncodeToString([]byte("short"))
		},
		"no session limit":         func(e map[string]string) { delete(e, "GATEWAY_MAX_SESSIONS") },
		"zero session limit":       func(e map[string]string) { e["GATEWAY_MAX_SESSIONS"] = "0" },
		"no transaction limit":     func(e map[string]string) { delete(e, "GATEWAY_MAX_LOGIN_TRANSACTIONS") },
		"negative pool":            func(e map[string]string) { e["GATEWAY_DB_MAX_CONNS"] = "-1" },
		"invalid switch":           func(e map[string]string) { e["GATEWAY_AUTH_ENABLED"] = "1" },
		"peer above default total": func(e map[string]string) { e["GATEWAY_LOGIN_STARTS_PER_PEER"] = "801" },
		"total below default peer": func(e map[string]string) { e["GATEWAY_LOGIN_STARTS_TOTAL"] = "59" },
		"per peer above total": func(e map[string]string) {
			e["GATEWAY_LOGIN_STARTS_PER_PEER"], e["GATEWAY_LOGIN_STARTS_TOTAL"] = "9", "3"
		},
		"invalid kagent target": func(e map[string]string) { e["GATEWAY_KAGENT_URL"] = "not a url" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			env := completeEnv(dsn)
			mutate(env)
			runRefused(t, env)
			if n := attempts.Load(); n != 0 {
				t.Fatalf("the gateway reached the database %d times before validating its configuration", n)
			}
		})
	}
}

func TestManagedStartupRefusesAnUnreachableDatabase(t *testing.T) {
	addr, attempts := countingServer(t) // accepts then hangs up: not a PostgreSQL server
	runRefused(t, completeEnv("postgres://gateway:"+dbCanary+"@"+addr+"/gateway?sslmode=disable"))
	if attempts.Load() == 0 {
		t.Error("the database was never contacted")
	}
}

func TestManagedStartupRefusesWrongDatabaseCredentials(t *testing.T) {
	db := newDatabase(t, true)
	wrong := strings.Replace(db.DSN, "postgres://postgres:", "postgres://postgres:"+dbCanary+"x", 1)
	runRefused(t, completeEnv(wrong))
}

func TestManagedStartupRequiresTheSchemaAndNeverMigrates(t *testing.T) {
	t.Run("empty database", func(t *testing.T) {
		db := newDatabase(t, false)
		_, err := runRefused(t, completeEnv(db.DSN))
		if !strings.Contains(err.Error(), "migrat") {
			t.Errorf("error does not tell the operator to migrate: %v", err)
		}
		if n := db.count(t, `SELECT count(*) FROM pg_tables WHERE schemaname = 'public'`); n != 0 {
			t.Errorf("the gateway created %d tables: it must never migrate", n)
		}
	})
	t.Run("sessions schema without the identity schema", func(t *testing.T) {
		db := newDatabase(t, false)
		if _, err := db.DB.Exec(readMigration(t, "0003_sessions.up.sql")); err != nil {
			t.Fatal(err)
		}
		before := db.count(t, `SELECT count(*) FROM pg_tables WHERE schemaname = 'public'`)
		_, err := runRefused(t, completeEnv(db.DSN))
		if !strings.Contains(err.Error(), "users") {
			t.Errorf("error does not name the missing table: %v", err)
		}
		if after := db.count(t, `SELECT count(*) FROM pg_tables WHERE schemaname = 'public'`); after != before {
			t.Errorf("tables went from %d to %d: the gateway must never migrate", before, after)
		}
	})
	t.Run("group policy without group metadata", func(t *testing.T) {
		db := newDatabase(t, true)
		if _, err := db.DB.Exec(readMigration(t, "0002_groups.down.sql")); err != nil {
			t.Fatal(err)
		}
		env := completeEnv(db.DSN)
		env["GATEWAY_ACCOUNT_POLICY"] = "both"
		_, err := runRefused(t, env)
		if !strings.Contains(err.Error(), "tenants") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("identity schema without the sessions schema", func(t *testing.T) {
		db := newDatabase(t, false)
		if _, err := db.DB.Exec(readMigration(t, "0001_identity_tenancy.up.sql")); err != nil {
			t.Fatal(err)
		}
		_, err := runRefused(t, completeEnv(db.DSN))
		if !strings.Contains(err.Error(), "web_sessions") {
			t.Errorf("error does not name the missing table: %v", err)
		}
	})
}

func TestManagedAuthenticationStaysOffWithoutExplicitActivation(t *testing.T) {
	addr, attempts := countingServer(t)
	env := completeEnv("postgres://gateway:" + dbCanary + "@" + addr + "/gateway")
	delete(env, "GATEWAY_AUTH_ENABLED")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready, done := make(chan net.Addr, 1), make(chan error, 1)
	go func() {
		done <- runWith(ctx, func(k string) string { return env[k] }, &syncBuffer{}, func(a net.Addr) { ready <- a }, overrides{})
	}()
	var base string
	select {
	case a := <-ready:
		base = "http://" + a.String()
	case err := <-done:
		t.Fatalf("run exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not start")
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, path := range []string{"/auth/login", "/auth/session"} {
		resp, err := noRedirect.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s = %d, want 404: login is not served unless explicitly enabled", path, resp.StatusCode)
		}
	}
	if attempts.Load() != 0 {
		t.Error("the database was contacted although managed authentication is disabled")
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("shutdown returned %v", err)
	}
}

func TestIncompatibleColumns(t *testing.T) {
	for _, change := range []string{"DROP COLUMN email", "ALTER COLUMN email TYPE varchar(20)"} {
		db := newDatabase(t, true)
		if _, err := db.DB.Exec("ALTER TABLE web_sessions " + change); err != nil {
			t.Fatal(err)
		}
		_, err := runRefused(t, completeEnv(db.DSN))
		if !strings.Contains(err.Error(), "web_sessions") {
			t.Errorf("expected incompatible table after %s, got %v", change, err)
		}
	}
}

func TestGroupScopeRequiresMembershipTrigger(t *testing.T) {
	db := newDatabase(t, true)
	if _, err := db.DB.Exec("ALTER TABLE memberships DISABLE TRIGGER memberships_membership_invariant"); err != nil {
		t.Fatal(err)
	}
	if err := requireSchema(context.Background(), db.DB, "both"); err == nil {
		t.Error("disabled membership trigger accepted")
	}
	if _, err := db.DB.Exec(`DROP TRIGGER memberships_membership_invariant ON memberships;
        CREATE CONSTRAINT TRIGGER memberships_membership_invariant AFTER INSERT ON memberships
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION enforce_tenant_membership_invariants()`); err != nil {
		t.Fatal(err)
	}
	if err := requireSchema(context.Background(), db.DB, "both"); err == nil {
		t.Error("insert-only trigger accepted")
	}
}

func TestGroupScopeRequiresRowLockPrivilege(t *testing.T) {
	db := newDatabase(t, true)
	db.DB.SetMaxOpenConns(1)
	role := "scope_reader_" + randomHex(6)
	exec := func(q string) {
		t.Helper()
		if _, err := db.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE ROLE " + role)
	exec("GRANT SELECT ON tenants TO " + role)
	exec("SET ROLE " + role)
	ctx := context.Background()
	if err := requireSchema(ctx, db.DB, "both"); err == nil || !strings.Contains(err.Error(), "UPDATE") {
		t.Fatalf("missing lock privilege: %v", err)
	}
	if err := requireSchema(ctx, db.DB, "personal"); err != nil {
		t.Fatal(err)
	}
	exec("RESET ROLE")
	exec("GRANT UPDATE (archived_at) ON tenants TO " + role)
	exec("SET ROLE " + role)
	if err := requireSchema(ctx, db.DB, "both"); err == nil {
		t.Error("missing UPDATE on lock_version accepted")
	}
	exec("RESET ROLE")
	exec("GRANT UPDATE (lock_version) ON tenants TO " + role)
	exec("SET ROLE " + role)
	if err := requireSchema(ctx, db.DB, "both"); err != nil {
		t.Fatal(err)
	}
	exec("RESET ROLE")
}

func TestManagedStartupRequiresTheAuditJournal(t *testing.T) {
	db := newDatabase(t, true)
	if _, err := db.DB.Exec(readMigration(t, "0046_audit_denial_aggregation.down.sql")); err != nil {
		t.Fatal(err)
	}
	for _, policy := range []string{"groups", "both"} {
		env := completeEnv(db.DSN)
		env["GATEWAY_ACCOUNT_POLICY"] = policy
		_, err := runRefused(t, env)
		if !strings.Contains(err.Error(), "audit_denial_windows") {
			t.Fatalf("%s: expected missing audit counters, got %v", policy, err)
		}
	}
}
