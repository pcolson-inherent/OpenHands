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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver "pgx"
)

// The tests run against a throwaway PostgreSQL container started by TestMain
// from the image of the #4 migration tests, with a random name, a random
// password, a port bound to 127.0.0.1 only and no volume. Nothing existing is
// reused and the container is removed when the tests end. Every test gets its
// own freshly migrated database.
//
//	POSTGRES_IMAGE            image to run (default postgres:18-alpine)
//	PROVISION_PG_REQUIRED=1   fail instead of skipping when Docker is missing

const migrationPath = "../../../migrations/sql/0001_identity_tenancy.up.sql"

var (
	adminDSN string // server level DSN, database "postgres"
	skipWhy  string // why no server is available, if so
	dbCount  atomic.Int64
)

func TestMain(m *testing.M) {
	cleanup, err := startPostgres()
	if err != nil {
		if os.Getenv("PROVISION_PG_REQUIRED") == "1" {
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

func startPostgres() (cleanup func(), err error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, fmt.Errorf("docker not found: %w", err)
	}
	image := os.Getenv("POSTGRES_IMAGE")
	if image == "" {
		image = "postgres:18-alpine"
	}
	name, password := "provision-pgtest-"+randomHex(6), randomHex(16)
	if out, err := docker("run", "-d", "--rm", "--name", name,
		"-e", "POSTGRES_PASSWORD="+password,
		"-p", "127.0.0.1::5432",
		"--tmpfs", "/var/lib/postgresql",
		image, "-c", "fsync=off", "-c", "max_connections=200"); err != nil {
		return nil, fmt.Errorf("docker run %s: %v: %s", image, err, out)
	}
	cleanup = func() { _, _ = docker("rm", "-f", name) }

	out, err := docker("port", name, "5432/tcp")
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("docker port: %v: %s", err, out)
	}
	addr := strings.Fields(strings.Split(out, "\n")[0])[0] // "127.0.0.1:49153"
	dsn := fmt.Sprintf("postgres://postgres:%s@%s/%%s?sslmode=disable", password, addr)

	adminDSN = fmt.Sprintf(dsn, "postgres")
	db, err := sql.Open("pgx", adminDSN)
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

func requirePostgres(t *testing.T) {
	t.Helper()
	if skipWhy != "" {
		t.Skip("no PostgreSQL available: " + skipWhy)
	}
}

// openDB returns a pool on a new empty database with the #4 migration applied.
func openDB(t *testing.T, maxConns int) *sql.DB {
	t.Helper()
	requirePostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	admin, err := sql.Open("pgx", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := fmt.Sprintf("pgstore_%d", dbCount.Add(1))
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}

	db, err := sql.Open("pgx", strings.Replace(adminDSN, "/postgres?", "/"+name+"?", 1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(maxConns)

	migration, err := os.ReadFile(filepath.FromSlash(migrationPath))
	if err != nil {
		t.Fatalf("the #4 migration is required next to the gateway: %v", err)
	}
	if _, err := db.ExecContext(ctx, string(migration)); err != nil {
		t.Fatalf("apply the #4 migration: %v", err)
	}
	return db
}

func count(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// orphanUsers counts accounts without their external reference.
func orphanUsers(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	err := db.QueryRow(`SELECT count(*) FROM users u
		WHERE NOT EXISTS (SELECT 1 FROM external_references r WHERE r.user_id = u.id)`).Scan(&n)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
