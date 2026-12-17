package spaces_test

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
// (random name, random passwords, port bound to 127.0.0.1, no volume). Every
// test gets its own database, built from the real migrations of the gateway
// (0001 and 0002, read from ../../migrations/sql) and nothing else. No column
// or constraint is added by hand. Nothing existing is reused.
//
//	POSTGRES_IMAGE          image to run (default postgres:18-alpine)
//	SPACES_PG_REQUIRED=1    fail instead of skipping when Docker is missing

const migrationsDir = "../../migrations/sql"

const (
	migration0001 = "0001_identity_tenancy.up.sql"
	migration0002 = "0002_groups.up.sql"
)

// appGrants is everything the gateway role gets: SELECT on the three tables the
// handler reads, as README.md documents. Not users, not any write.
const appGrants = `GRANT SELECT ON external_references, tenants, memberships TO gw_app`

var (
	hostPort    string
	adminPass   string
	appPass     string
	skipWhy     string
	databaseSeq atomic.Int64
)

func TestMain(m *testing.M) {
	cleanup, err := startPostgres()
	if err != nil {
		if os.Getenv("SPACES_PG_REQUIRED") == "1" {
			fmt.Fprintln(os.Stderr, "spaces tests: PostgreSQL is required:", err)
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

func dsn(user, pass, database string) string {
	return fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=disable", user, pass, hostPort, database)
}

func startPostgres() (cleanup func(), err error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, fmt.Errorf("docker not found: %w", err)
	}
	image := os.Getenv("POSTGRES_IMAGE")
	if image == "" {
		image = "postgres:18-alpine"
	}
	name := "spaces-pgtest-" + randomHex(6)
	adminPass, appPass = randomHex(16), randomHex(16)
	if out, err := docker("run", "-d", "--rm", "--name", name,
		"-e", "POSTGRES_PASSWORD="+adminPass,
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
	hostPort = strings.Fields(strings.Split(out, "\n")[0])[0]

	db, err := sql.Open("pgx", dsn("postgres", adminPass, "postgres"))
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
	// The application role owns nothing and is not a superuser: it reads with
	// exactly the grants of appGrants, as in production.
	if _, err := db.Exec("CREATE ROLE gw_app LOGIN PASSWORD '" + appPass + "'"); err != nil {
		cleanup()
		return nil, err
	}
	return cleanup, nil
}

// env is one migrated database with two pools: admin (superuser, used to seed
// and to change memberships behind the gateway's back) and app (the
// unprivileged role the gateway runs as).
type env struct {
	admin *sql.DB
	app   *sql.DB
}

// newEnv is a database migrated with 0001 and 0002, as a deployment that
// exposes groups requires.
func newEnv(t *testing.T) env {
	t.Helper()
	return newEnvWith(t, migration0001, migration0002)
}

// newEnvWith applies exactly the given migration files, in order.
func newEnvWith(t *testing.T, migrations ...string) env {
	t.Helper()
	if skipWhy != "" {
		t.Skip("no PostgreSQL available: " + skipWhy)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	root, err := sql.Open("pgx", dsn("postgres", adminPass, "postgres"))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	name := fmt.Sprintf("spaces_%d", databaseSeq.Add(1))
	if _, err := root.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}

	admin, err := sql.Open("pgx", dsn("postgres", adminPass, name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	for _, file := range migrations {
		migration, err := os.ReadFile(filepath.Join(migrationsDir, file))
		if err != nil {
			t.Fatalf("the migration %s is required next to the gateway: %v", file, err)
		}
		if _, err := admin.ExecContext(ctx, string(migration)); err != nil {
			t.Fatalf("apply the migration %s: %v", file, err)
		}
	}
	if _, err := admin.ExecContext(ctx, appGrants); err != nil {
		t.Fatalf("grant the application role: %v", err)
	}

	app, err := sql.Open("pgx", dsn("gw_app", appPass, name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	return env{admin: admin, app: app}
}

// relaxNameRule drops the 0002 rule that ties tenants.name to the kind. Tests
// use it to store what the real schema forbids (a group without a name, a
// personal tenant with one) and prove that the package fails closed, or never
// serves it, even on corrupted data.
func (e env) relaxNameRule(t *testing.T) {
	t.Helper()
	e.exec(t, `ALTER TABLE tenants DROP CONSTRAINT tenants_name_kind_check`)
}

// Seed helpers write through the admin pool, in one transaction where the
// deferred triggers of the migration require it.

const testIssuer = "https://idp.test/realms/canvas"

func (e env) user(t *testing.T, issuer, subject string) string {
	t.Helper()
	tx, err := e.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var id string
	if err := tx.QueryRow(`INSERT INTO users DEFAULT VALUES RETURNING id::text`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO external_references (user_id, issuer, subject) VALUES ($1::uuid, $2, $3)`,
		id, issuer, subject); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return id
}

// personal inserts a personal tenant. With an empty dbName it only uses the
// columns of 0001, so it also works on a database that stops there. A dbName is
// whatever tenants.name holds for it, which 0002 forbids: call relaxNameRule
// first. The package must not serve it.
func (e env) personal(t *testing.T, owner, dbName string) string {
	t.Helper()
	if dbName == "" {
		return e.tenantWith(t, owner, `INSERT INTO tenants (kind, personal_owner_user_id) VALUES ('personal', $1::uuid) RETURNING id::text`, owner)
	}
	return e.tenantWith(t, owner, `INSERT INTO tenants (kind, personal_owner_user_id, name) VALUES ('personal', $1::uuid, $2) RETURNING id::text`, owner, dbName)
}

func (e env) group(t *testing.T, owner, name string) string {
	t.Helper()
	return e.tenantWith(t, owner, `INSERT INTO tenants (kind, name) VALUES ('group', $1) RETURNING id::text`, name)
}

// bareGroup inserts a group with the columns of 0001 only, the way a database
// that stops at 0001 can hold one: it has no name.
func (e env) bareGroup(t *testing.T, owner string) string {
	t.Helper()
	return e.tenantWith(t, owner, `INSERT INTO tenants (kind) VALUES ('group') RETURNING id::text`)
}

// tenantWith inserts a tenant and its owner membership in one transaction.
func (e env) tenantWith(t *testing.T, owner, insert string, args ...any) string {
	t.Helper()
	tx, err := e.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var id string
	if err := tx.QueryRow(insert, args...).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')`, id, owner); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return id
}

func (e env) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := e.admin.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func (e env) join(t *testing.T, tenantID, user, role string) {
	t.Helper()
	e.exec(t, `INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, $3)`, tenantID, user, role)
}

func (e env) setRole(t *testing.T, tenantID, user, role string) {
	t.Helper()
	e.exec(t, `UPDATE memberships SET role = $3 WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, tenantID, user, role)
}

func (e env) leave(t *testing.T, tenantID, user string) {
	t.Helper()
	e.exec(t, `DELETE FROM memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, tenantID, user)
}

func (e env) archive(t *testing.T, tenantID string) {
	t.Helper()
	e.exec(t, `UPDATE tenants SET archived_at = now() WHERE id = $1::uuid`, tenantID)
}

func (e env) unarchive(t *testing.T, tenantID string) {
	t.Helper()
	e.exec(t, `UPDATE tenants SET archived_at = NULL WHERE id = $1::uuid`, tenantID)
}
