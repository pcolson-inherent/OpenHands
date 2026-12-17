package tenantscope_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver "pgx"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// The tests run against a throwaway PostgreSQL container started by TestMain
// (random name, random passwords, port bound to 127.0.0.1, no volume). Every
// test gets its own freshly migrated database. Nothing existing is reused.
//
//	POSTGRES_IMAGE              image to run (default postgres:18-alpine)
//	TENANTSCOPE_PG_REQUIRED=1   fail instead of skipping when Docker is missing

// The real migrations, applied in order: 0001 (identity and tenancy), 0002
// (group lifecycle: tenants.archived_at) and 0011 (synchronized memberships and
// the effective_memberships view). The tests never write their own copy of any
// of them.
var migrationPaths = []string{
	"../../migrations/sql/0001_identity_tenancy.up.sql",
	"../../migrations/sql/0002_groups.up.sql",
	"../../migrations/sql/0011_group_sync.up.sql",
}

// fixtureSchema stands for the tables of a resource owner (sessions, notes...)
// that the gateway does not have yet. It shows what such a table must declare
// for the scope to be a real boundary: a tenant column in every key, composite
// references that cannot cross tenants, and a row level security policy on the
// transaction local settings the scope sets.
const fixtureSchema = `
CREATE TABLE notes (
    tenant_id uuid NOT NULL REFERENCES tenants (id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    author_id uuid NOT NULL,
    title text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, author_id) REFERENCES memberships (tenant_id, user_id)
);
CREATE TABLE note_items (
    tenant_id uuid NOT NULL,
    note_id uuid NOT NULL,
    body text NOT NULL,
    FOREIGN KEY (tenant_id, note_id) REFERENCES notes (tenant_id, id)
);
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE note_items ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON notes
    USING (tenant_id = NULLIF(current_setting('gateway.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('gateway.tenant_id', true), '')::uuid);
CREATE POLICY tenant_isolation ON note_items
    USING (tenant_id = NULLIF(current_setting('gateway.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('gateway.tenant_id', true), '')::uuid);
GRANT SELECT ON users, external_references, tenants, memberships TO gw_app;
GRANT SELECT ON synced_memberships, effective_memberships TO gw_app;
-- Locking the tenant row (SELECT ... FOR SHARE, see GroupArchive) needs the
-- UPDATE privilege on one column. The gateway role already archives groups, so
-- the least it can be given for the check is the archived_at column.
GRANT UPDATE (archived_at) ON tenants TO gw_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON notes, note_items TO gw_app;
`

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
		if os.Getenv("TENANTSCOPE_PG_REQUIRED") == "1" {
			fmt.Fprintln(os.Stderr, "tenantscope tests: PostgreSQL is required:", err)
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
	name := "tenantscope-pgtest-" + randomHex(6)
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
	// The application role owns nothing and is not a superuser, so row level
	// security applies to it exactly as in production.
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

func newEnv(t *testing.T, appConns int) env {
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
	name := fmt.Sprintf("tenantscope_%d", databaseSeq.Add(1))
	if _, err := root.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}

	admin, err := sql.Open("pgx", dsn("postgres", adminPass, name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	for _, path := range migrationPaths {
		migration, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("the migrations are required next to the gateway: %v", err)
		}
		if _, err := admin.ExecContext(ctx, string(migration)); err != nil {
			t.Fatalf("apply %s: %v", path, err)
		}
	}
	if _, err := admin.ExecContext(ctx, fixtureSchema); err != nil {
		t.Fatalf("apply the fixture schema: %v", err)
	}

	app, err := sql.Open("pgx", dsn("gw_app", appPass, name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	app.SetMaxOpenConns(appConns)
	return env{admin: admin, app: app}
}

// seed helpers: they write through the admin pool, in one transaction where
// the deferred triggers of the migration require it.

func (e env) user(t *testing.T, subject string) access.UserID {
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
		id, testIssuer, subject); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	u, err := access.ParseUserID(id)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (e env) personal(t *testing.T, owner access.UserID) tenant.ID {
	t.Helper()
	return e.tenantWith(t, owner, `INSERT INTO tenants (kind, personal_owner_user_id) VALUES ('personal', $1::uuid) RETURNING id::text`, owner.String())
}

func (e env) group(t *testing.T, owner access.UserID) tenant.ID {
	t.Helper()
	return e.tenantWith(t, owner, `INSERT INTO tenants (kind, name) VALUES ('group', 'test group') RETURNING id::text`)
}

// tenantWith inserts a tenant and its owner membership in one transaction.
func (e env) tenantWith(t *testing.T, owner access.UserID, insert string, args ...any) tenant.ID {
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
	if _, err := tx.Exec(`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')`,
		id, owner.String()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	tid, err := tenant.Parse(id)
	if err != nil {
		t.Fatal(err)
	}
	return tid
}

func (e env) join(t *testing.T, tid tenant.ID, u access.UserID, role access.Role) {
	t.Helper()
	if _, err := e.admin.Exec(`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, $3)`,
		tid.String(), u.String(), string(role)); err != nil {
		t.Fatal(err)
	}
}

// archive and unarchive change the group lifecycle behind the gateway's back,
// as the group module (issue #8) does in production.
func (e env) archive(t *testing.T, tid tenant.ID) {
	t.Helper()
	if _, err := e.admin.Exec(`UPDATE tenants SET archived_at = now(), updated_at = now() WHERE id = $1::uuid`, tid.String()); err != nil {
		t.Fatal(err)
	}
}

func (e env) unarchive(t *testing.T, tid tenant.ID) {
	t.Helper()
	if _, err := e.admin.Exec(`UPDATE tenants SET archived_at = NULL, updated_at = now() WHERE id = $1::uuid`, tid.String()); err != nil {
		t.Fatal(err)
	}
}

func (e env) setRole(t *testing.T, tid tenant.ID, u access.UserID, role access.Role) {
	t.Helper()
	if _, err := e.admin.Exec(`UPDATE memberships SET role = $3 WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		tid.String(), u.String(), string(role)); err != nil {
		t.Fatal(err)
	}
}

func (e env) remove(t *testing.T, tid tenant.ID, u access.UserID) {
	t.Helper()
	if _, err := e.admin.Exec(`DELETE FROM memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		tid.String(), u.String()); err != nil {
		t.Fatal(err)
	}
}
