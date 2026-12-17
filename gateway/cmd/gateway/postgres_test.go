package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver "pgx"
)

// The PostgreSQL tests use a throwaway container started on first use, with a
// random name and password, a port bound to 127.0.0.1 only, a tmpfs data
// directory and no volume. Nothing existing is reused, every test gets its own
// database and the container is removed when the tests end.
//
//	POSTGRES_IMAGE         image to run (default postgres:18-alpine)
//	GATEWAY_PG_REQUIRED=1  fail instead of skipping when Docker is missing

const migrationsDir = "../../migrations/sql"

var (
	pgOnce    sync.Once
	pgCleanup func()
	adminDSN  string
	pgSkipWhy string
	dbCount   atomic.Int64
)

func TestMain(m *testing.M) {
	code := m.Run()
	if pgCleanup != nil {
		pgCleanup()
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

func startPostgres() (func(), string, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, "", fmt.Errorf("docker not found: %w", err)
	}
	image := os.Getenv("POSTGRES_IMAGE")
	if image == "" {
		image = "postgres:18-alpine"
	}
	name, password := "gateway-main-pgtest-"+randomHex(6), randomHex(16)
	if out, err := docker("run", "-d", "--rm", "--name", name,
		"-e", "POSTGRES_PASSWORD="+password,
		"-p", "127.0.0.1::5432",
		"--tmpfs", "/var/lib/postgresql",
		image, "-c", "fsync=off", "-c", "max_connections=300"); err != nil {
		return nil, "", fmt.Errorf("docker run %s: %v: %s", image, err, out)
	}
	cleanup := func() { _, _ = docker("rm", "-f", name) }

	out, err := docker("port", name, "5432/tcp")
	if err != nil {
		cleanup()
		return nil, "", fmt.Errorf("docker port: %v: %s", err, out)
	}
	addr := strings.Fields(strings.Split(out, "\n")[0])[0]
	dsn := fmt.Sprintf("postgres://postgres:%s@%s/postgres?sslmode=disable", password, addr)

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		cleanup()
		return nil, "", err
	}
	defer db.Close()
	deadline := time.Now().Add(90 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err = db.PingContext(ctx)
		cancel()
		if err == nil {
			return cleanup, dsn, nil
		}
		if time.Now().After(deadline) {
			cleanup()
			return nil, "", fmt.Errorf("postgres did not become ready: %w", err)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func requirePostgres(t *testing.T) {
	t.Helper()
	pgOnce.Do(func() {
		cleanup, dsn, err := startPostgres()
		if err != nil {
			pgSkipWhy = err.Error()
			return
		}
		pgCleanup, adminDSN = cleanup, dsn
	})
	if pgSkipWhy != "" {
		if os.Getenv("GATEWAY_PG_REQUIRED") == "1" {
			t.Fatal("PostgreSQL is required: " + pgSkipWhy)
		}
		t.Skip("no PostgreSQL available: " + pgSkipWhy)
	}
}

func readMigration(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.FromSlash(migrationsDir), name))
	if err != nil {
		t.Fatalf("migration %s: %v", name, err)
	}
	return string(b)
}

// testDatabase is a new database on the throwaway server.
type testDatabase struct {
	// DSN is the connection string the gateway under test is given.
	DSN string
	// Name is the database name, for pg_stat_activity.
	Name string
	// DB is a pool for the test's own queries.
	DB *sql.DB
}

// newDatabase returns a new empty database. With migrate, migrations 0001
// (identity), 0002 (groups) 0003 (sessions) and 0027 (audit) are applied, the schema the gateway requires.
func newDatabase(t *testing.T, migrate bool) testDatabase {
	t.Helper()
	requirePostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	admin, err := sql.Open("pgx", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := fmt.Sprintf("gateway_main_%d", dbCount.Add(1))
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	dsn := strings.Replace(adminDSN, "/postgres?", "/"+name+"?", 1)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if migrate {
		for _, m := range []string{"0001_identity_tenancy.up.sql", "0002_groups.up.sql", "0003_sessions.up.sql", "0027_audit.up.sql", "0046_audit_denial_aggregation.up.sql"} {
			if _, err := db.ExecContext(ctx, readMigration(t, m)); err != nil {
				t.Fatalf("apply %s: %v", m, err)
			}
		}
	}
	return testDatabase{DSN: dsn, Name: name, DB: db}
}

func (d testDatabase) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := d.DB.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// serverConnections counts the connections other than the test's own that are
// open on the database.
func (d testDatabase) serverConnections(t *testing.T) int {
	t.Helper()
	return d.count(t, "SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()", d.Name)
}
