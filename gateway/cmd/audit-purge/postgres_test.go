package main

import (
	"bytes"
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
// directory and no volume. Every test gets its own database and its own roles,
// and the container is removed when the tests end.
//
//	POSTGRES_IMAGE              image to run (default postgres:18-alpine)
//	AUDIT_PURGE_PG_REQUIRED=1   fail instead of skipping when Docker is missing

const migrationsDir = "../../migrations/sql"

var (
	pgOnce          sync.Once
	pgCleanup       func()
	pgHostDSN       string // DSN template: user, password, database
	pgSuperPassword string
	pgSkipWhy       string
	dbCount         atomic.Int64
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

func startPostgres() (cleanup func(), template, password string, err error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, "", "", fmt.Errorf("docker not found: %w", err)
	}
	image := os.Getenv("POSTGRES_IMAGE")
	if image == "" {
		image = "postgres:18-alpine"
	}
	name := "audit-purge-pgtest-" + randomHex(6)
	password = randomHex(16)
	if out, err := docker("run", "-d", "--rm", "--name", name,
		"-e", "POSTGRES_PASSWORD="+password,
		"-p", "127.0.0.1::5432",
		"--tmpfs", "/var/lib/postgresql",
		image, "-c", "fsync=off", "-c", "max_connections=100"); err != nil {
		return nil, "", "", fmt.Errorf("docker run %s: %v: %s", image, err, out)
	}
	cleanup = func() { _, _ = docker("rm", "-f", name) }

	out, err := docker("port", name, "5432/tcp")
	if err != nil {
		cleanup()
		return nil, "", "", fmt.Errorf("docker port: %v: %s", err, out)
	}
	addr := strings.Fields(strings.Split(out, "\n")[0])[0]
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		cleanup()
		return nil, "", "", fmt.Errorf("container port is not bound to loopback: %s", addr)
	}
	template = fmt.Sprintf("postgres://%%s:%%s@%s/%%s?sslmode=disable", addr)

	db, err := sql.Open("pgx", fmt.Sprintf(template, "postgres", password, "postgres"))
	if err != nil {
		cleanup()
		return nil, "", "", err
	}
	defer db.Close()
	deadline := time.Now().Add(90 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err = db.PingContext(ctx)
		cancel()
		if err == nil {
			return cleanup, template, password, nil
		}
		if time.Now().After(deadline) {
			cleanup()
			return nil, "", "", fmt.Errorf("postgres did not become ready: %w", err)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func requirePostgres(t *testing.T) {
	t.Helper()
	pgOnce.Do(func() {
		cleanup, template, password, err := startPostgres()
		if err != nil {
			pgSkipWhy = err.Error()
			return
		}
		pgCleanup, pgHostDSN, pgSuperPassword = cleanup, template, password
	})
	if pgSkipWhy != "" {
		if os.Getenv("AUDIT_PURGE_PG_REQUIRED") == "1" {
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

func superuserDSN(database string) string {
	return fmt.Sprintf(pgHostDSN, "postgres", pgSuperPassword, database)
}

// auditDatabase is a database with 0027 and 0028 applied and two roles: the
// purge job's and the gateway's.
type auditDatabase struct {
	Admin       *sql.DB
	PurgeDSN    string
	GatewayDSN  string
	purgeRole   string
	gatewayRole string
}

func newAuditDatabase(t *testing.T) auditDatabase {
	t.Helper()
	requirePostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	boot, err := sql.Open("pgx", superuserDSN("postgres"))
	if err != nil {
		t.Fatal(err)
	}
	defer boot.Close()
	n := dbCount.Add(1)
	name := fmt.Sprintf("auditpurge_%d", n)
	if _, err := boot.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("pgx", superuserDSN(name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	for _, m := range []string{"0027_audit.up.sql", "0028_audit_purge_minimum_retention.up.sql"} {
		if _, err := admin.ExecContext(ctx, readMigration(t, m)); err != nil {
			t.Fatalf("apply %s: %v", m, err)
		}
	}

	d := auditDatabase{Admin: admin, purgeRole: fmt.Sprintf("purge_job_%d", n), gatewayRole: fmt.Sprintf("gateway_app_%d", n)}
	for _, r := range []string{d.purgeRole, d.gatewayRole} {
		if _, err := admin.ExecContext(ctx, fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD 'pw-%s-%s'`, r, r, "s3cr3t")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if b, err := sql.Open("pgx", superuserDSN("postgres")); err == nil {
				_, _ = b.Exec("DROP ROLE IF EXISTS " + r)
				b.Close()
			}
		})
	}
	mustExec(t, admin, fmt.Sprintf(`GRANT EXECUTE ON FUNCTION audit_purge_before(timestamptz) TO %s`, d.purgeRole))
	mustExec(t, admin, fmt.Sprintf(`GRANT INSERT, SELECT ON audit_events TO %s`, d.gatewayRole))
	d.PurgeDSN = fmt.Sprintf(pgHostDSN, d.purgeRole, "pw-"+d.purgeRole+"-s3cr3t", name)
	d.GatewayDSN = fmt.Sprintf(pgHostDSN, d.gatewayRole, "pw-"+d.gatewayRole+"-s3cr3t", name)
	return d
}

func mustExec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%v\n--\n%.200s", err, q)
	}
}

// seed inserts an event whose age is measured on the clock of the database.
func (d auditDatabase) seed(t *testing.T, age string) {
	t.Helper()
	mustExec(t, d.Admin, `INSERT INTO audit_events (id, occurred_at, tenant_id, actor_id, correlation_id, operation, outcome, reason, resource_type)
		VALUES (gen_random_uuid(), clock_timestamp() - $1::interval, '3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
		        '0123456789abcdef0123456789abcdef', 'session.read', 'deny', 'session_private', 'session')`, age)
}

func (d auditDatabase) count(t *testing.T) int {
	t.Helper()
	var n int
	if err := d.Admin.QueryRow(`SELECT count(*) FROM audit_events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// runReal runs the command against PostgreSQL with the given clock offset.
func runReal(t *testing.T, dsn string, offset time.Duration, extra ...string) (int, string) {
	t.Helper()
	var stderr bytes.Buffer
	kv := append([]string{envPurgeDSN, dsn}, extra...)
	code := run(context.Background(), env(kv...), &stderr, deps{
		now:  func() time.Time { return time.Now().Add(offset) },
		open: openPostgres,
	})
	return code, stderr.String()
}

func TestPurgeAgainstPostgresWithTheRestrictedRole(t *testing.T) {
	d := newAuditDatabase(t)
	d.seed(t, "31 days")
	d.seed(t, "30 days 1 minute")
	d.seed(t, "29 days 23 hours")
	d.seed(t, "1 hour")

	code, out := runReal(t, d.PurgeDSN, 0, "GATEWAY_AUDIT_RETENTION_DAYS", "30")

	if code != exitOK || !strings.Contains(out, "deleted=2") {
		t.Fatalf("exit %d: %s", code, out)
	}
	if n := d.count(t); n != 2 {
		t.Fatalf("%d events left, want the two within 30 days", n)
	}
	if strings.Contains(out, "s3cr3t") {
		t.Errorf("the password reached the output: %s", out)
	}
}

func TestPurgeKeepsEverythingYoungerThanALongerRetention(t *testing.T) {
	d := newAuditDatabase(t)
	d.seed(t, "100 days")
	d.seed(t, "89 days")

	code, out := runReal(t, d.PurgeDSN, 0, "GATEWAY_AUDIT_RETENTION_DAYS", "90")

	if code != exitOK || d.count(t) != 1 {
		t.Fatalf("exit %d, %d events: %s", code, d.count(t), out)
	}
}

// Clock coherence against the real database clock: a host slightly ahead is
// not refused by the 30 day floor, a host slightly behind purges less, and a
// host far off purges nothing.
func TestPurgeClockCoherenceAgainstPostgres(t *testing.T) {
	t.Run("a host 30 seconds ahead is not refused by the database floor", func(t *testing.T) {
		d := newAuditDatabase(t)
		d.seed(t, "30 days 10 seconds") // older than the database's 30 days, younger than the host's
		d.seed(t, "1 hour")

		code, out := runReal(t, d.PurgeDSN, 30*time.Second, "GATEWAY_AUDIT_RETENTION_DAYS", "30")

		if code != exitOK {
			t.Fatalf("exit %d: %s", code, out)
		}
		if n := d.count(t); n != 1 {
			t.Fatalf("%d events left, want 1: the event older than 30 days on the database clock goes", n)
		}
	})

	t.Run("a host 30 seconds behind purges less, never more", func(t *testing.T) {
		d := newAuditDatabase(t)
		d.seed(t, "30 days 10 seconds")

		code, out := runReal(t, d.PurgeDSN, -30*time.Second, "GATEWAY_AUDIT_RETENTION_DAYS", "30")

		if code != exitOK || d.count(t) != 1 {
			t.Fatalf("exit %d, %d events: %s", code, d.count(t), out)
		}
	})

	for name, offset := range map[string]time.Duration{"ahead": 2 * time.Minute, "behind": -2 * time.Minute} {
		t.Run("a host two minutes "+name+" purges nothing", func(t *testing.T) {
			d := newAuditDatabase(t)
			d.seed(t, "400 days")

			code, out := runReal(t, d.PurgeDSN, offset)

			if code != exitFailure || d.count(t) != 1 || !strings.Contains(out, "clock") {
				t.Fatalf("exit %d, %d events: %s", code, d.count(t), out)
			}
		})
	}
}

func TestPurgeWithTheGatewayLoginFailsAndDeletesNothing(t *testing.T) {
	d := newAuditDatabase(t)
	d.seed(t, "400 days")

	code, out := runReal(t, d.GatewayDSN, 0)

	if code != exitFailure {
		t.Fatalf("exit %d: %s", code, out)
	}
	if d.count(t) != 1 {
		t.Fatal("the gateway role deleted an event")
	}
	if strings.Contains(out, "s3cr3t") {
		t.Errorf("the password reached the output: %s", out)
	}
}

func TestPurgeFailsCleanlyOnAnUnreachableOrWrongDatabase(t *testing.T) {
	d := newAuditDatabase(t)
	wrongPassword := strings.Replace(d.PurgeDSN, "s3cr3t", "wr0ng-p4ss", 1)

	code, out := runReal(t, wrongPassword, 0)

	if code != exitFailure || strings.Contains(out, "wr0ng-p4ss") || strings.Contains(out, "s3cr3t") {
		t.Fatalf("exit %d, output: %s", code, out)
	}
}
