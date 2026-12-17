package httpaudit_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver "pgx"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/httpaudit"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// The tests run against a throwaway PostgreSQL container started by TestMain:
// random name, random password, port bound to 127.0.0.1 only, tmpfs data
// directory, no volume. Nothing existing is reused and the container is removed
// when the tests end. Every test gets its own database, and the handler runs
// with a restricted role, not with the superuser that seeds the data.
//
//	POSTGRES_IMAGE         image to run (default postgres:18-alpine)
//	AUDIT_PG_REQUIRED=1    fail instead of skipping when Docker is missing

const migrationsDir = "../../../migrations/sql"

var (
	pgAddr     string
	pgPassword string
	skipWhy    string
	dbCount    atomic.Int64
)

func TestMain(m *testing.M) {
	cleanup, err := startPostgres()
	if err != nil {
		if os.Getenv("AUDIT_PG_REQUIRED") == "1" {
			fmt.Fprintln(os.Stderr, "httpaudit tests: PostgreSQL is required:", err)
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
	name := "httpaudit-pgtest-" + randomHex(6)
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
	pgAddr = strings.Fields(strings.Split(out, "\n")[0])[0]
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

// Identifiers shared by the tests.
const (
	tenantA = "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	tenantB = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	tenantP = "7a7a7a7a-1111-4222-8333-444444444444" // personal tenant of alice
	ghostT  = "12121212-3434-4565-8787-989898989898" // does not exist

	alice = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" // owner of A and owner of her personal tenant
	bob   = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" // admin of A and of B
	carol = "cccccccc-cccc-4ccc-8ccc-cccccccccccc" // member of A
	dave  = "dddddddd-dddd-4ddd-8ddd-dddddddddddd" // reader of A
	erin  = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee" // owner of B
	frank = "ffffffff-ffff-4fff-8fff-ffffffffffff" // admin of A only
	ghost = "ghost"                                // authenticated at the IdP, no account
)

var (
	t0           = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cursorKey    = []byte("0123456789abcdef0123456789abcdef-test")
	otherKey     = []byte("fedcba9876543210fedcba9876543210-test")
	defaultRetDy = 90
)

// fakeClock moves one millisecond at every reading, so events recorded by the
// handler are strictly ordered.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(time.Millisecond)
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// sessions is the stand-in for the session layer. The session is named by a
// header the test sets; the handler under test never reads it.
type sessions struct {
	mu  sync.Mutex
	err error
}

func (s *sessions) fail(err error) { s.mu.Lock(); s.err = err; s.mu.Unlock() }

func (s *sessions) Authenticate(r *http.Request) (httpapi.Identity, error) {
	s.mu.Lock()
	err := s.err
	s.mu.Unlock()
	if err != nil {
		return httpapi.Identity{}, err
	}
	name := r.Header.Get("X-Test-Session")
	if name == "" {
		return httpapi.Identity{}, httpapi.ErrUnauthenticated
	}
	return httpapi.Identity{Issuer: "https://idp.test", Subject: "sub-" + name}, nil
}

type options struct {
	policy    provision.Policy
	retention int // days
	key       []byte
	window    time.Duration // denial window, default one hour
}

type env struct {
	t        *testing.T
	admin    *sql.DB // superuser: seeds and inspects
	app      *sql.DB // restricted role used by the handler
	dbRole   string
	h        http.Handler
	clock    *fakeClock
	sessions *sessions
	metrics  *audit.Counters
	seq      atomic.Int64
}

func newEnv(t *testing.T, mods ...func(*options)) *env {
	t.Helper()
	if skipWhy != "" {
		t.Skip("no PostgreSQL available: " + skipWhy)
	}
	o := options{policy: provision.PolicyGroups, retention: defaultRetDy, key: cursorKey}
	for _, m := range mods {
		m(&o)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	super, err := sql.Open("pgx", dsn("postgres", pgPassword, "postgres"))
	if err != nil {
		t.Fatal(err)
	}
	defer super.Close()
	name := fmt.Sprintf("httpaudit_%d", dbCount.Add(1))
	role := "gw_app_" + randomHex(4)
	rolePass := randomHex(16)
	for _, q := range []string{
		"CREATE DATABASE " + name,
		"CREATE ROLE " + role + " LOGIN PASSWORD '" + rolePass + "'",
		"REVOKE ALL ON DATABASE " + name + " FROM PUBLIC",
		"GRANT CONNECT ON DATABASE " + name + " TO " + role,
	} {
		if _, err := super.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	admin, err := sql.Open("pgx", dsn("postgres", pgPassword, name))
	if err != nil {
		t.Fatal(err)
	}
	admin.SetMaxOpenConns(4)
	for _, m := range []string{"0001_identity_tenancy.up.sql", "0002_groups.up.sql", "0027_audit.up.sql", "0046_audit_denial_aggregation.up.sql"} {
		mustExec(t, admin, readMigration(t, m))
	}
	// The least privilege the route needs, and nothing else.
	mustExec(t, admin, `GRANT USAGE ON SCHEMA public TO `+role+`;
		GRANT SELECT ON external_references, tenants, memberships TO `+role+`;
		GRANT SELECT, INSERT ON audit_events TO `+role+`;
		GRANT SELECT, INSERT, UPDATE ON audit_denial_windows TO `+role)
	app, err := sql.Open("pgx", dsn(role, rolePass, name))
	if err != nil {
		t.Fatal(err)
	}
	app.SetMaxOpenConns(8)

	e := &env{t: t, admin: admin, app: app, dbRole: role, clock: &fakeClock{t: t0}, sessions: &sessions{}, metrics: &audit.Counters{}}
	t.Cleanup(func() {
		app.Close()
		admin.Close()
		s, err := sql.Open("pgx", dsn("postgres", pgPassword, "postgres"))
		if err == nil {
			_, _ = s.Exec("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)")
			_, _ = s.Exec("DROP ROLE IF EXISTS " + role)
			s.Close()
		}
	})

	ret, err := audit.NewRetention(time.Duration(o.retention) * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.h, err = httpaudit.NewPostgres(httpaudit.Config{
		DB: app, Sessions: e.sessions, Policy: o.policy, Retention: ret, CursorKey: o.key, Clock: e.clock.Now,
		Metrics: e.metrics, DenialWindow: o.window,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// world seeds two group tenants (A and B), a personal tenant and their members.
func (e *env) world() {
	for _, u := range []string{alice, bob, carol, dave, erin, frank} {
		e.account(u)
	}
	e.group(tenantA, alice)
	e.group(tenantB, erin)
	e.role(tenantA, bob, access.RoleAdmin)
	e.role(tenantA, carol, access.RoleMember)
	e.role(tenantA, dave, access.RoleReader)
	e.role(tenantA, frank, access.RoleAdmin)
	e.role(tenantB, bob, access.RoleAdmin)
	mustExec(e.t, e.admin, `BEGIN;
		INSERT INTO tenants (id, kind, personal_owner_user_id) VALUES ('`+tenantP+`', 'personal', '`+alice+`');
		INSERT INTO memberships (tenant_id, user_id, role) VALUES ('`+tenantP+`', '`+alice+`', 'owner');
		COMMIT;`)
}

func (e *env) account(id string) {
	mustExec(e.t, e.admin, `BEGIN;
		INSERT INTO users (id) VALUES ('`+id+`');
		INSERT INTO external_references (user_id, issuer, subject) VALUES ('`+id+`', 'https://idp.test', 'sub-`+id+`');
		COMMIT;`)
}

func (e *env) group(tenantID, owner string) {
	mustExec(e.t, e.admin, `BEGIN;
		INSERT INTO tenants (id, kind, name) VALUES ('`+tenantID+`', 'group', 'Group `+tenantID[:4]+`');
		INSERT INTO memberships (tenant_id, user_id, role) VALUES ('`+tenantID+`', '`+owner+`', 'owner');
		COMMIT;`)
}

func (e *env) role(tenantID, user string, r access.Role) {
	mustExec(e.t, e.admin, `INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id, user_id) DO UPDATE SET role = EXCLUDED.role`, tenantID, user, string(r))
}

func (e *env) unmember(tenantID, user string) {
	mustExec(e.t, e.admin, `DELETE FROM memberships WHERE tenant_id = $1 AND user_id = $2`, tenantID, user)
}

func (e *env) archive(tenantID string) {
	mustExec(e.t, e.admin, `UPDATE tenants SET archived_at = now() WHERE id = $1`, tenantID)
}

// seed appends an event of the journal of tenantID directly, at time at.
func (e *env) seed(tenantID, actor string, op audit.Operation, at time.Time) string {
	e.t.Helper()
	n := e.seq.Add(1)
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
	tid, err := tenant.Parse(tenantID)
	if err != nil {
		e.t.Fatal(err)
	}
	a, err := access.ParseUserID(actor)
	if err != nil {
		e.t.Fatal(err)
	}
	corr, err := audit.ParseCorrelationID(fmt.Sprintf("%032x", n))
	if err != nil {
		e.t.Fatal(err)
	}
	st, err := pgstore.New(e.admin)
	if err != nil {
		e.t.Fatal(err)
	}
	ev := audit.Event{ID: id, Time: at, Entry: audit.Entry{
		Correlation: corr, Actor: a, Tenant: tid, Operation: op, Outcome: audit.OutcomeAllow, Reason: access.ReasonAllowed,
		Resource: audit.Resource{Type: audit.ResourceTenant, ID: tenantID},
	}}
	if err := st.Append(context.Background(), ev); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// seedRoleChange appends a role change event, as the membership service records it.
func (e *env) seedRoleChange(tenantID, actor, target string, prev, next access.Role, at time.Time) string {
	e.t.Helper()
	n := e.seq.Add(1)
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
	tid, _ := tenant.Parse(tenantID)
	a, _ := access.ParseUserID(actor)
	corr, _ := audit.ParseCorrelationID(fmt.Sprintf("%032x", n))
	st, err := pgstore.New(e.admin)
	if err != nil {
		e.t.Fatal(err)
	}
	ev := audit.Event{ID: id, Time: at, Entry: audit.Entry{
		Correlation: corr, Actor: a, Tenant: tid, Operation: audit.Operation(access.ActionMembershipChangeRole),
		Outcome: audit.OutcomeAllow, Reason: access.ReasonAllowed,
		Resource:     audit.Resource{Type: audit.ResourceMembership, ID: target},
		PreviousRole: prev, NewRole: next,
	}}
	if err := st.Append(context.Background(), ev); err != nil {
		e.t.Fatal(err)
	}
	return id
}

type response struct {
	status int
	header http.Header
	body   []byte
}

// get sends GET path as the session named as ("" for none).
func (e *env) get(path, as string) response { return e.do(http.MethodGet, path, as, nil) }

func (e *env) do(method, path, as string, hdr map[string]string) response {
	e.t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if as != "" {
		req.Header.Set("X-Test-Session", as)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	res := rec.Result()
	b, _ := io.ReadAll(res.Body)
	return response{status: res.StatusCode, header: res.Header, body: b}
}

type eventJSON struct {
	ID            string `json:"id"`
	Time          string `json:"time"`
	CorrelationID string `json:"correlation_id"`
	ActorID       string `json:"actor_id"`
	Operation     string `json:"operation"`
	Outcome       string `json:"outcome"`
	Reason        string `json:"reason"`
	Resource      struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"resource"`
	PreviousRole string `json:"previous_role"`
	NewRole      string `json:"new_role"`
	RepeatCount  int64  `json:"repeat_count"`
	LastRepeatAt string `json:"last_repeat_at"`
}

type listJSON struct {
	TenantID      string      `json:"tenant_id"`
	RetentionDays int         `json:"retention_days"`
	Events        []eventJSON `json:"events"`
	NextCursor    string      `json:"next_cursor"`
}

// list decodes a 200 answer strictly: a field the contract does not name fails.
func (e *env) list(r response) listJSON {
	e.t.Helper()
	if r.status != http.StatusOK {
		e.t.Fatalf("status = %d, want 200: %s", r.status, r.body)
	}
	dec := json.NewDecoder(bytes.NewReader(r.body))
	dec.DisallowUnknownFields()
	var l listJSON
	if err := dec.Decode(&l); err != nil {
		e.t.Fatalf("decode: %v: %s", err, r.body)
	}
	return l
}

type problemJSON struct {
	Code      string `json:"code"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	RequestID string `json:"request_id"`
}

func (e *env) problem(r response) problemJSON {
	e.t.Helper()
	if ct := r.header.Get("Content-Type"); ct != "application/problem+json" {
		e.t.Fatalf("content type = %q, want a problem: %s", ct, r.body)
	}
	dec := json.NewDecoder(bytes.NewReader(r.body))
	dec.DisallowUnknownFields()
	var p problemJSON
	if err := dec.Decode(&p); err != nil {
		e.t.Fatalf("decode problem: %v: %s", err, r.body)
	}
	if p.Status != r.status || p.RequestID != r.header.Get("X-Request-Id") {
		e.t.Fatalf("problem %+v does not match status %d / request id %q", p, r.status, r.header.Get("X-Request-Id"))
	}
	return p
}

// stored is a row of audit_events as the database holds it.
type stored struct {
	ID, Actor, Corr, Op, Outcome, Reason, ResType, ResID string
}

// journal returns every stored event of tenantID, oldest first.
func (e *env) journal(tenantID string) []stored {
	e.t.Helper()
	rows, err := e.admin.Query(`SELECT id::text, actor_id::text, correlation_id, operation, outcome, reason,
		resource_type, coalesce(resource_id::text, '') FROM audit_events WHERE tenant_id = $1 ORDER BY occurred_at, id`, tenantID)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []stored
	for rows.Next() {
		var s stored
		if err := rows.Scan(&s.ID, &s.Actor, &s.Corr, &s.Op, &s.Outcome, &s.Reason, &s.ResType, &s.ResID); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

// refusals counts the refusals of the journal of tenantID, written or counted:
// the denied events plus the repeats folded into their counters. "" means every
// tenant.
func (e *env) refusals(tenantID string) int {
	e.t.Helper()
	var n int
	if err := e.admin.QueryRow(`SELECT
		(SELECT count(*) FROM audit_events WHERE outcome = 'deny' AND ($1 = '' OR tenant_id::text = $1))
		+ (SELECT coalesce(sum(occurrences - 1), 0) FROM audit_denial_windows WHERE $1 = '' OR tenant_id::text = $1)`,
		tenantID).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) total() int {
	var n int
	if err := e.admin.QueryRow(`SELECT count(*) FROM audit_events`).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func path(tenantID, query string) string {
	p := "/v1/tenants/" + tenantID + "/audit"
	if query != "" {
		p += "?" + query
	}
	return p
}
