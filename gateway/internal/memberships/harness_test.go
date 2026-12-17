package memberships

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

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/groups"
	"github.com/pcolson-inherent/openhands/gateway/internal/groups/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// The tests run against a throwaway PostgreSQL server. Either TestMain starts
// a container (random name, random password, port bound to 127.0.0.1, no
// volume, removed at the end), or the caller supplies a disposable server:
//
//	POSTGRES_IMAGE            image to run (default postgres:18-alpine)
//	MEMBERSHIPS_PG_ADMIN_DSN  DSN of an already running DISPOSABLE server, used
//	                          instead of starting a container. Databases are
//	                          created on it and never dropped.
//	MEMBERSHIPS_PG_REQUIRED=1 fail instead of skipping when no server is available
//
// Every test gets its own database with the real migrations 0001 (identity and
// tenancy, #4) and 0002 (group lifecycle columns, #8) applied.

var migrationPaths = []string{
	"../../migrations/sql/0001_identity_tenancy.up.sql",
	"../../migrations/sql/0002_groups.up.sql",
}

// syncMigrationPaths add migration 0011 (synchronized memberships, #11) for the
// tests of Config.GroupSync.
var syncMigrationPaths = append(append([]string{}, migrationPaths...),
	"../../migrations/sql/0011_group_sync.up.sql")

var (
	adminDSN string
	skipWhy  string
	dbCount  atomic.Int64
	runID    = randomHex(4)
)

func TestMain(m *testing.M) {
	cleanup, err := startPostgres()
	if err != nil {
		if os.Getenv("MEMBERSHIPS_PG_REQUIRED") == "1" {
			fmt.Fprintln(os.Stderr, "memberships tests: PostgreSQL is required:", err)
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

func waitReady(dsn string) error {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	deadline := time.Now().Add(90 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err = db.PingContext(ctx)
		cancel()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("postgres did not become ready: %w", err)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func startPostgres() (cleanup func(), err error) {
	if dsn := os.Getenv("MEMBERSHIPS_PG_ADMIN_DSN"); dsn != "" {
		adminDSN = dsn
		return nil, waitReady(dsn)
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, fmt.Errorf("docker not found: %w", err)
	}
	image := os.Getenv("POSTGRES_IMAGE")
	if image == "" {
		image = "postgres:18-alpine"
	}
	name, password := "memberships-pgtest-"+randomHex(6), randomHex(16)
	if out, err := docker("run", "-d", "--rm", "--name", name,
		"-e", "POSTGRES_PASSWORD="+password,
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
	addr := strings.Fields(strings.Split(out, "\n")[0])[0]
	adminDSN = fmt.Sprintf("postgres://postgres:%s@%s/postgres?sslmode=disable", password, addr)
	if err := waitReady(adminDSN); err != nil {
		cleanup()
		return nil, err
	}
	return cleanup, nil
}

// testDB returns a pool on a new database with migrations 0001 and 0002 applied.
func testDB(t *testing.T, maxConns int) *sql.DB {
	t.Helper()
	return newDB(t, maxConns, migrationPaths...)
}

// testDBSync returns a pool with migrations 0001, 0002 and 0011 applied.
func testDBSync(t *testing.T, maxConns int) *sql.DB {
	t.Helper()
	return newDB(t, maxConns, syncMigrationPaths...)
}

// newDB returns a pool on a new database with the given migration files applied.
func newDB(t *testing.T, maxConns int, migrations ...string) *sql.DB {
	t.Helper()
	if skipWhy != "" {
		t.Skip("no PostgreSQL available: " + skipWhy)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	admin, err := sql.Open("pgx", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := fmt.Sprintf("memberships_%s_%d", runID, dbCount.Add(1))
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", strings.Replace(adminDSN, "/postgres?", "/"+name+"?", 1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(maxConns)

	for _, path := range migrations {
		migration, err := os.ReadFile(filepath.FromSlash(path))
		if err != nil {
			t.Fatalf("the real migration %s is required next to the gateway: %v", path, err)
		}
		if _, err := db.ExecContext(ctx, string(migration)); err != nil {
			t.Fatalf("apply %s: %v", path, err)
		}
	}
	return db
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// fixture seeds accounts and tenants directly in SQL, independently of the
// code under test.
type fixture struct {
	t  *testing.T
	db *sql.DB
}

func (f fixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.Exec(q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

// user creates an account with its external reference and its personal tenant.
func (f fixture) user() (access.UserID, tenant.ID) {
	f.t.Helper()
	id := newUUID()
	tx, err := f.db.Begin()
	if err != nil {
		f.t.Fatal(err)
	}
	defer tx.Rollback()
	personal := newUUID()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (id) VALUES ($1)`, []any{id}},
		{`INSERT INTO external_references (user_id, issuer, subject) VALUES ($1, $2, $3)`, []any{id, testIssuer, "sub-" + id}},
		{`INSERT INTO tenants (id, kind, personal_owner_user_id) VALUES ($1, 'personal', $2)`, []any{personal, id}},
		{`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1, $2, 'owner')`, []any{personal, id}},
	} {
		if _, err := tx.Exec(q.sql, q.args...); err != nil {
			f.t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		f.t.Fatal(err)
	}
	return mustUser(f.t, id), mustTenant(f.t, personal)
}

const testIssuer = "https://idp.test"

// identityOf is the OIDC identity fixture.user stored for u.
func identityOf(u access.UserID) httpapi.Identity {
	return httpapi.Identity{Issuer: testIssuer, Subject: "sub-" + u.String()}
}

// realGroup creates a group through the real group lifecycle store (#8,
// groups/pgstore) with owner as its initial owner.
func (f fixture) realGroup(owner access.UserID) tenant.ID {
	f.t.Helper()
	store, err := pgstore.New(f.db)
	if err != nil {
		f.t.Fatal(err)
	}
	id := mustTenant(f.t, newUUID())
	oid := identityOf(owner)
	_, err = store.CreateGroupWithOwner(context.Background(),
		groups.Group{ID: id, Kind: groups.KindGroup, Name: "Real group"},
		groups.Identity{Issuer: oid.Issuer, Subject: oid.Subject}, groups.RoleOwner)
	if err != nil {
		f.t.Fatalf("create group: %v", err)
	}
	return id
}

// realArchive archives a group through the real group lifecycle store.
func (f fixture) realArchive(ctx context.Context, owner access.UserID, g tenant.ID) error {
	store, err := pgstore.New(f.db)
	if err != nil {
		f.t.Fatal(err)
	}
	i := identityOf(owner)
	_, err = store.ArchiveGroup(ctx, g, groups.Identity{Issuer: i.Issuer, Subject: i.Subject}, time.Now())
	return err
}

// group creates a group tenant with the given owners.
func (f fixture) group(owners ...access.UserID) tenant.ID {
	f.t.Helper()
	id := newUUID()
	tx, err := f.db.Begin()
	if err != nil {
		f.t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO tenants (id, kind, name) VALUES ($1, 'group', $2)`, id, "Group "+id); err != nil {
		f.t.Fatal(err)
	}
	for _, o := range owners {
		if _, err := tx.Exec(`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1, $2, 'owner')`, id, o.String()); err != nil {
			f.t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		f.t.Fatal(err)
	}
	return mustTenant(f.t, id)
}

// tx runs statements in one transaction: the invariants of migration 0001
// (an owner per group, an external reference per account) are checked at commit.
func (f fixture) tx(stmts ...[]any) {
	f.t.Helper()
	tx, err := f.db.Begin()
	if err != nil {
		f.t.Fatal(err)
	}
	defer tx.Rollback()
	for _, s := range stmts {
		if _, err := tx.Exec(s[0].(string), s[1:]...); err != nil {
			f.t.Fatalf("%v: %v", s[0], err)
		}
	}
	if err := tx.Commit(); err != nil {
		f.t.Fatal(err)
	}
}

func (f fixture) member(t tenant.ID, u access.UserID, role access.Role) {
	f.t.Helper()
	f.exec(`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1, $2, $3)`, t.String(), u.String(), string(role))
}

// roleOf returns the stored role, or "" when u is not a member of t.
func (f fixture) roleOf(t tenant.ID, u access.UserID) access.Role {
	f.t.Helper()
	var r string
	err := f.db.QueryRow(`SELECT role FROM memberships WHERE tenant_id = $1 AND user_id = $2`, t.String(), u.String()).Scan(&r)
	if err == sql.ErrNoRows {
		return ""
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return access.Role(r)
}

func (f fixture) owners(t tenant.ID) int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRow(`SELECT count(*) FROM memberships WHERE tenant_id = $1 AND role = 'owner'`, t.String()).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f fixture) members(t tenant.ID) int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRow(`SELECT count(*) FROM memberships WHERE tenant_id = $1`, t.String()).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func mustUser(t *testing.T, s string) access.UserID {
	t.Helper()
	u, err := access.ParseUserID(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func mustTenant(t *testing.T, s string) tenant.ID {
	t.Helper()
	id, err := tenant.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// archive archives a group the way the group lifecycle (#8) does: the
// archived_at column of the tenant row, written under the tenant row lock.
func (f fixture) archive(t tenant.ID) {
	f.t.Helper()
	f.exec(`UPDATE tenants SET archived_at = now(), updated_at = now() WHERE id = $1 AND kind = 'group'`, t.String())
}

// archivedAt reports whether the stored tenant row is archived.
func (f fixture) archived(t tenant.ID) bool {
	f.t.Helper()
	var a bool
	if err := f.db.QueryRow(`SELECT archived_at IS NOT NULL FROM tenants WHERE id = $1`, t.String()).Scan(&a); err != nil {
		f.t.Fatal(err)
	}
	return a
}

// active is the real archive guard: it reads tenants.archived_at, so a group
// created by the fixtures is active until fixture.archive archives it.
var active = PostgresArchiveGuard()

// synced seeds a synchronized membership (table synced_memberships, 0011) that
// expires after ttl; a negative ttl seeds an expired one. The clock is the
// database one, like the effective_memberships view.
func (f fixture) synced(t tenant.ID, u access.UserID, role access.Role, ttl time.Duration) {
	f.t.Helper()
	f.exec(`INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
	        VALUES ($1, $2, $3, now() + ($4 * interval '1 second'))`,
		t.String(), u.String(), string(role), ttl.Seconds())
}

// syncedRole returns the stored synchronized role (expired or not), or "".
func (f fixture) syncedRole(t tenant.ID, u access.UserID) access.Role {
	f.t.Helper()
	var r string
	err := f.db.QueryRow(`SELECT role FROM synced_memberships WHERE tenant_id = $1 AND user_id = $2`, t.String(), u.String()).Scan(&r)
	if err == sql.ErrNoRows {
		return ""
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return access.Role(r)
}

// effectiveRole reads the effective_memberships view of 0011.
func (f fixture) effectiveRole(t tenant.ID, u access.UserID) access.Role {
	f.t.Helper()
	var r string
	err := f.db.QueryRow(`SELECT role FROM effective_memberships WHERE tenant_id = $1 AND user_id = $2`, t.String(), u.String()).Scan(&r)
	if err == sql.ErrNoRows {
		return ""
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return access.Role(r)
}
