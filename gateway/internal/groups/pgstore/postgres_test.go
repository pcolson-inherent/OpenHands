package pgstore_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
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

// The tests start a throwaway PostgreSQL 18 container (default image
// postgres:18-alpine, override with POSTGRES_IMAGE) with a random name, a
// random password, a port bound to 127.0.0.1 only and no persistent volume.
// Nothing existing is reused and the container is removed when the tests end.
// Every test gets its own freshly created database.
//
//	POSTGRES_IMAGE           image to run (default postgres:18-alpine)
//	GROUPS_PG_REQUIRED=1     fail instead of skipping when Docker is missing

const (
	migration0001Up   = "0001_identity_tenancy.up.sql"
	migration0002Up   = "0002_groups.up.sql"
	migration0002Down = "0002_groups.down.sql"
	migration0011Up   = "0011_group_sync.up.sql"
)

var (
	adminDSN string // server-level DSN, database "postgres"
	skipWhy  string // why no server is available, if so
	dbCount  atomic.Int64
)

func TestMain(m *testing.M) {
	cleanup, err := startPostgres()
	if err != nil {
		if os.Getenv("GROUPS_PG_REQUIRED") == "1" {
			fmt.Fprintln(os.Stderr, "groups/pgstore tests: PostgreSQL is required:", err)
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
	name, password := "groups-pgtest-"+randomHex(6), randomHex(16)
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

// newDatabase creates a brand-new empty database inside the ephemeral
// container and returns a pool bound to it.
func newDatabase(t *testing.T, maxConns int) *sql.DB {
	t.Helper()
	requirePostgres(t)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	admin, err := sql.Open("pgx", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()

	name := fmt.Sprintf("groups_%d_%s", dbCount.Add(1), randomHex(4))
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}

	db, err := sql.Open("pgx", strings.Replace(adminDSN, "/postgres?", "/"+name+"?", 1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(maxConns)
	return db
}

func migrationPath(name string) string {
	return filepath.Join("..", "..", "..", "migrations", "sql", name)
}

func applyMigration(t *testing.T, db *sql.DB, name string) {
	t.Helper()
	sqlBytes, err := os.ReadFile(migrationPath(name))
	if err != nil {
		t.Fatalf("read migration %s: %v", name, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := db.ExecContext(ctx, string(sqlBytes)); err != nil {
		t.Fatalf("apply migration %s: %v", name, err)
	}
}

// openDB creates a database with migrations 0001 and 0002 applied.
func openDB(t *testing.T) *sql.DB {
	t.Helper()
	db := newDatabase(t, 12)
	applyMigration(t, db, migration0001Up)
	applyMigration(t, db, migration0002Up)
	return db
}

// openSyncDB creates a database with migrations 0001, 0002 and 0011 applied,
// the schema required by pgstore.WithEffectiveMemberships.
func openSyncDB(t *testing.T) *sql.DB {
	t.Helper()
	db := openDB(t)
	applyMigration(t, db, migration0011Up)
	return db
}

// openDBAt0001 creates a database with only the #4 foundation migration.
func openDBAt0001(t *testing.T) *sql.DB {
	t.Helper()
	db := newDatabase(t, 8)
	applyMigration(t, db, migration0001Up)
	return db
}

func sqlStateOf(err error) string {
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		return state.SQLState()
	}
	return ""
}
