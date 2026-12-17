package pgstore_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver "pgx"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// The tests run against a throwaway PostgreSQL container started by TestMain,
// with a random name, a random password, a port bound to 127.0.0.1 only, a
// tmpfs data directory and no volume. Nothing existing is reused and the
// container is removed when the tests end. Every test gets its own database.
//
//	POSTGRES_IMAGE         image to run (default postgres:18-alpine)
//	AUDIT_PG_REQUIRED=1    fail instead of skipping when Docker is missing

const migrationsDir = "../../../migrations/sql"

var (
	pgAddr     string // 127.0.0.1:port of the container
	pgPassword string // password of the postgres superuser
	skipWhy    string // why no server is available, if so
	dbCount    atomic.Int64
)

func TestMain(m *testing.M) {
	cleanup, err := startPostgres()
	if err != nil {
		if os.Getenv("AUDIT_PG_REQUIRED") == "1" {
			fmt.Fprintln(os.Stderr, "pgstore tests: PostgreSQL is required:", err)
			os.Exit(1)
		}
		skipWhy = err.Error()
	}
	code := m.Run()
	if cleanup != nil {
		cleanup()
	}
	os.Exit(code)
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func docker(args ...string) (string, error) {
	out, err := exec.Command("docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func dsn(user, password, database string) string {
	return fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=disable", user, password, pgAddr, database)
}

func startPostgres() (cleanup func(), err error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, fmt.Errorf("docker not found: %w", err)
	}
	image := os.Getenv("POSTGRES_IMAGE")
	if image == "" {
		image = "postgres:18-alpine"
	}
	name := "audit-pgtest-" + randomHex(6)
	pgPassword = randomHex(16)
	if out, err := docker("run", "-d", "--rm", "--name", name,
		"-e", "POSTGRES_PASSWORD="+pgPassword,
		"-p", "127.0.0.1::5432",
		"--tmpfs", "/var/lib/postgresql",
		image, "-c", "fsync=off", "-c", "max_connections=300"); err != nil {
		return nil, fmt.Errorf("docker run %s: %v: %s", image, err, out)
	}
	cleanup = func() { _, _ = docker("rm", "-f", name) }

	out, err := docker("port", name, "5432/tcp")
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("docker port: %v: %s", err, out)
	}
	pgAddr = strings.Fields(strings.Split(out, "\n")[0])[0] // "127.0.0.1:49153"
	if !strings.HasPrefix(pgAddr, "127.0.0.1:") {
		cleanup()
		return nil, fmt.Errorf("container port is not bound to loopback: %s", pgAddr)
	}

	db, err := sql.Open("pgx", dsn("postgres", pgPassword, "postgres"))
	if err != nil {
		cleanup()
		return nil, err
	}
	defer db.Close()
	deadline := time.Now().Add(90 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err = db.PingContext(ctx)
		cancel()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			cleanup()
			return nil, fmt.Errorf("postgres did not become ready: %w", err)
		}
		time.Sleep(300 * time.Millisecond)
	}
	return cleanup, nil
}

func requirePostgres(t testing.TB) {
	t.Helper()
	if skipWhy != "" {
		t.Skip("no PostgreSQL available: " + skipWhy)
	}
}

func readMigration(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.FromSlash(migrationsDir), name))
	if err != nil {
		t.Fatalf("migration %s: %v", name, err)
	}
	return string(b)
}

func mustExec(t testing.TB, db *sql.DB, query string, args ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := db.ExecContext(ctx, query, args...); err != nil {
		t.Fatalf("%v\n--\n%.300s", err, query)
	}
}

// newDatabase creates an empty database and returns its name and a pool on it.
func newDatabase(t testing.TB, maxConns int) (string, *sql.DB) {
	t.Helper()
	requirePostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	admin, err := sql.Open("pgx", dsn("postgres", pgPassword, "postgres"))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := fmt.Sprintf("auditstore_%d", dbCount.Add(1))
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", dsn("postgres", pgPassword, name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(maxConns)
	return name, db
}

// emptyDB returns a pool on a new empty database, with no migration applied.
func emptyDB(t testing.TB, maxConns int) *sql.DB {
	_, db := newDatabase(t, maxConns)
	return db
}

// openDB returns a pool on a new database with 0027_audit and 0046 applied:
// neither depends on the identity schema.
func openDB(t testing.TB, maxConns int) *sql.DB {
	db := emptyDB(t, maxConns)
	mustExec(t, db, readMigration(t, "0027_audit.up.sql"))
	mustExec(t, db, readMigration(t, "0046_audit_denial_aggregation.up.sql"))
	return db
}

// openIdentityDB returns a pool on a new database with 0001 (identity, tenants,
// memberships) then 0027 applied.
func openIdentityDB(t testing.TB, maxConns int) *sql.DB {
	db := emptyDB(t, maxConns)
	mustExec(t, db, readMigration(t, "0001_identity_tenancy.up.sql"))
	mustExec(t, db, readMigration(t, "0027_audit.up.sql"))
	mustExec(t, db, readMigration(t, "0046_audit_denial_aggregation.up.sql"))
	return db
}

func count(t testing.TB, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// catalog lists every table, index, constraint, trigger and function of the
// public schema, one line each, sorted.
func catalog(t testing.TB, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`
		SELECT 'relation ' || c.relname || ' ' || c.relkind::text FROM pg_class c
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		  WHERE n.nspname = 'public' AND c.relkind IN ('r', 'i', 'S', 'v')
		UNION ALL
		SELECT 'constraint ' || conname FROM pg_constraint c
		  JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = 'public'
		UNION ALL
		SELECT 'trigger ' || tgname FROM pg_trigger WHERE NOT tgisinternal
		UNION ALL
		SELECT 'function ' || p.proname FROM pg_proc p
		  JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

// Identifiers shared by the tests.
const (
	tenantAID = "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	tenantBID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	aliceID   = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	bobID     = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	carolID   = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	daveID    = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	sessionID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	corrHex   = "0123456789abcdef0123456789abcdef"
)

func mustTenant(t testing.TB, s string) tenant.ID {
	t.Helper()
	id, err := tenant.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustUser(t testing.TB, s string) access.UserID {
	t.Helper()
	id, err := access.ParseUserID(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustCorr(t testing.TB, s string) audit.CorrelationID {
	t.Helper()
	c, err := audit.ParseCorrelationID(s)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var eventSeq atomic.Int64

// event builds a valid denied session read, with a fresh id.
func event(t testing.TB, ten, actor string, at time.Time) audit.Event {
	t.Helper()
	return audit.Event{
		ID:   fmt.Sprintf("00000000-0000-4000-8000-%012d", eventSeq.Add(1)),
		Time: at.UTC(),
		Entry: audit.Entry{
			Correlation: mustCorr(t, corrHex),
			Actor:       mustUser(t, actor),
			Tenant:      mustTenant(t, ten),
			Operation:   audit.Operation(access.ActionSessionRead),
			Outcome:     audit.OutcomeDeny,
			Reason:      access.ReasonSessionPrivate,
			Resource:    audit.Resource{Type: audit.ResourceSession, ID: sessionID},
		},
	}
}
