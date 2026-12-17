package memberships

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	auditpg "github.com/pcolson-inherent/openhands/gateway/internal/audit/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
)

// These tests need the audit package (#27) and its migration 0027 next to the
// memberships package. They run against the real migrations and the real audit
// store; nothing here fakes the journal.

const (
	auditMigration       = "../../migrations/sql/0027_audit.up.sql"
	auditDenialMigration = "../../migrations/sql/0046_audit_denial_aggregation.up.sql"
)

func auditMigrations() []string {
	return append(append([]string{}, migrationPaths...), auditMigration, auditDenialMigration)
}

func auditDB(t *testing.T, maxConns int) *sql.DB { return newDB(t, maxConns, auditMigrations()...) }

// syncBuffer is a log sink safe for concurrent writers.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func newAuditedService(t *testing.T, maxConns int, opt AuditJournalOptions) (*Service, fixture) {
	t.Helper()
	db := auditDB(t, maxConns)
	svc, err := NewService(db, active, provision.PolicyBoth, WithJournal(NewAuditJournal(opt)))
	if err != nil {
		t.Fatal(err)
	}
	return svc, fixture{t: t, db: db}
}

type auditRow struct {
	Tenant, Actor, Correlation, Operation, Outcome, Reason string
	ResourceType, ResourceID, Previous, New                string
	At                                                     time.Time
}

func (f fixture) events() []auditRow {
	f.t.Helper()
	rows, err := f.db.Query(`SELECT tenant_id::text, actor_id::text, correlation_id, operation, outcome, reason,
	       resource_type, coalesce(resource_id::text,''), coalesce(previous_role,''), coalesce(new_role,''), occurred_at
	FROM audit_events ORDER BY occurred_at, id`)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var r auditRow
		if err := rows.Scan(&r.Tenant, &r.Actor, &r.Correlation, &r.Operation, &r.Outcome, &r.Reason,
			&r.ResourceType, &r.ResourceID, &r.Previous, &r.New, &r.At); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	return out
}

// counted is the number of repeated refusals folded into counters.
func (f fixture) counted() int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRow(`SELECT coalesce(sum(occurrences - 1), 0) FROM audit_denial_windows`).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// failJournalWrites makes every insert into the journal fail with a driver
// message that carries a recognisable secret.
func failJournalWrites(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{
		`CREATE FUNCTION audit_events_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'SECRET-DRIVER-TEXT'; END $$`,
		`CREATE TRIGGER audit_events_refuse BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION audit_events_refuse()`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuditJournalRecordsEachMutationInTheTenantJournal(t *testing.T) {
	fixed := time.Date(2030, 1, 2, 3, 4, 5, 123456000, time.UTC)
	for _, m := range mutations() {
		t.Run(m.name, func(t *testing.T) {
			svc, f := newAuditedService(t, 5, AuditJournalOptions{Clock: func() time.Time { return fixed }})
			call, want := m.run(t, svc, f)
			if err := call(); err != nil {
				t.Fatal(err)
			}
			ev := f.events()
			if len(ev) != 1 {
				t.Fatalf("events = %+v, want exactly one", ev)
			}
			e := ev[0]
			if !e.At.Equal(fixed) {
				t.Fatalf("occurred_at = %v, want the server clock %v", e.At, fixed)
			}
			got := auditRow{e.Tenant, e.Actor, "", e.Operation, e.Outcome, e.Reason, e.ResourceType, e.ResourceID, e.Previous, e.New, fixed}
			wantRow := auditRow{
				Tenant: want.Tenant.String(), Actor: want.Actor.String(), Operation: string(want.Action),
				Outcome: "allow", Reason: "allowed", ResourceType: "membership", ResourceID: want.Target.String(),
				Previous: string(want.PreviousRole), New: string(want.NewRole), At: fixed,
			}
			if got != wantRow {
				t.Fatalf("event = %+v\nwant    %+v", got, wantRow)
			}
			if !correlationShape.MatchString(e.Correlation) {
				t.Fatalf("correlation %q", e.Correlation)
			}
		})
	}
}

func TestAuditJournalIsOffUnlessEnabled(t *testing.T) {
	db := auditDB(t, 5)
	svc, err := NewService(db, active, provision.PolicyBoth) // no WithJournal
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{t: t, db: db}
	owner, _ := f.user()
	m, _ := f.user()
	g := f.group(owner)
	f.member(g, m, access.RoleMember)
	if _, err := svc.ChangeRole(context.Background(), owner, g, m, access.RoleReader); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Add(context.Background(), m, g, owner, access.RoleReader); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	if n := len(f.events()); n != 0 {
		t.Fatalf("%d events written by a service that was not given a journal", n)
	}
}

// Without a trace there is no change, and the cause stays out of the error and
// of the log.
func TestAuditWriteFailureRollsEveryMutationBack(t *testing.T) {
	for _, m := range mutations() {
		t.Run(m.name, func(t *testing.T) {
			var logs syncBuffer
			svc, f := newAuditedService(t, 5, AuditJournalOptions{Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			call, want := m.run(t, svc, f)
			failJournalWrites(t, f.db)
			members, target, actor := f.members(want.Tenant), f.roleOf(want.Tenant, want.Target), f.roleOf(want.Tenant, want.Actor)

			err := call()
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("want ErrUnavailable, got %v", err)
			}
			if strings.Contains(err.Error(), "SECRET-DRIVER-TEXT") || strings.Contains(fmt.Sprintf("%+v", err), "SECRET-DRIVER-TEXT") {
				t.Fatalf("the error carries the driver text: %q", err)
			}
			if f.members(want.Tenant) != members || f.roleOf(want.Tenant, want.Target) != target || f.roleOf(want.Tenant, want.Actor) != actor {
				t.Fatal("the membership change was not rolled back")
			}
			if n := len(f.events()); n != 0 {
				t.Fatalf("%d events survive a rolled back transaction", n)
			}
			if strings.Contains(logs.String(), "SECRET-DRIVER-TEXT") {
				t.Fatalf("the log carries the driver text: %s", logs.String())
			}
			if !strings.Contains(logs.String(), "audit") {
				t.Fatalf("the failure must be reported: %q", logs.String())
			}
		})
	}
}

func TestAuditRefusalIsRecordedAfterRollbackAndIsolatedByTenant(t *testing.T) {
	svc, f := newAuditedService(t, 1, AuditJournalOptions{}) // one connection: no write inside the refused transaction
	ctx := context.Background()
	owner, _ := f.user()
	member, _ := f.user()
	outsider, _ := f.user()
	g := f.group(owner)
	f.member(g, member, access.RoleMember)
	mine := f.group(outsider)

	// 1. a member may not promote anyone.
	_, err := svc.ChangeRole(ctx, member, g, member, access.RoleAdmin)
	if !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	// 2. an outsider reaches into a group that is not theirs.
	if err := svc.Remove(ctx, outsider, g, member); !errors.Is(err, ErrForbidden) {
		t.Fatal(err)
	}
	// 3. the owner tries to leave without transferring.
	if err := svc.Leave(ctx, owner, g); !errors.Is(err, ErrOwnerMustTransfer) {
		t.Fatal(err)
	}

	ev := f.events()
	if len(ev) != 3 {
		t.Fatalf("events = %+v", ev)
	}
	for _, e := range ev {
		if e.Tenant != g.String() || e.Outcome != "deny" || e.Reason == "allowed" || e.Reason == "other" {
			t.Fatalf("refusal event = %+v", e)
		}
		if e.Tenant == mine.String() {
			t.Fatal("a refusal must be traced in the tenant it targets, not in the requester's own")
		}
	}
	if ev[0].Operation != "membership.change_role" || ev[0].Actor != member.String() || ev[0].Reason != string(access.ReasonRoleNotPermitted) && ev[0].Reason != string(access.ReasonRoleChangeDenied) {
		t.Fatalf("event 0 = %+v", ev[0])
	}
	if ev[1].Operation != "membership.remove" || ev[1].Actor != outsider.String() || ev[1].Reason != string(access.ReasonNotMember) {
		t.Fatalf("event 1 = %+v", ev[1])
	}
	if ev[2].Operation != "membership.leave" || ev[2].Actor != owner.String() || ev[2].Reason != string(access.ReasonRoleNotPermitted) {
		t.Fatalf("event 2 = %+v", ev[2])
	}
	if f.roleOf(g, member) != access.RoleMember || f.roleOf(g, owner) != access.RoleOwner || f.members(g) != 2 {
		t.Fatal("a refusal must not write")
	}
}

func TestAuditRefusalSurvivesAJournalFailure(t *testing.T) {
	var logs syncBuffer
	svc, f := newAuditedService(t, 3, AuditJournalOptions{Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	owner, _ := f.user()
	member, _ := f.user()
	g := f.group(owner)
	f.member(g, member, access.RoleMember)
	failJournalWrites(t, f.db)
	_, err := svc.Add(context.Background(), member, g, mustUser(t, newUUID()), access.RoleReader)
	if reasonOf(t, err) != access.ReasonRoleNotPermitted {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(logs.String(), "SECRET-DRIVER-TEXT") || !strings.Contains(logs.String(), "audit") {
		t.Fatalf("log = %q", logs.String())
	}
}

// Of eight concurrent removals of one member exactly one succeeds; the journal
// holds one allow for it, and the refusals of the others are written once and
// counted: none is lost, none is written twice.
func TestAuditStaysConsistentUnderConcurrency(t *testing.T) {
	svc, f := newAuditedService(t, 20, AuditJournalOptions{})
	owner, _ := f.user()
	m, _ := f.user()
	g := f.group(owner)
	f.member(g, m, access.RoleMember)

	const n = 8
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- svc.Remove(context.Background(), owner, g, m) }()
	}
	wg.Wait()
	close(errs)
	ok := 0
	for err := range errs {
		if err == nil {
			ok++
		}
	}
	allow, deny := 0, 0
	for _, e := range f.events() {
		switch e.Outcome {
		case "allow":
			allow++
		case "deny":
			deny++
		}
	}
	if ok != 1 || allow != 1 || deny != 1 || f.counted() != n-2 {
		t.Fatalf("successes=%d allow=%d deny events=%d counted=%d, want 1, 1, 1 and %d", ok, allow, deny, f.counted(), n-2)
	}
}

func TestAuditReadiness(t *testing.T) {
	ctx := context.Background()
	j := NewAuditJournal(AuditJournalOptions{})

	t.Run("migration 0027 missing", func(t *testing.T) {
		db := testDB(t, 2)
		if err := j.Ready(ctx, db); err == nil {
			t.Fatal("a missing journal table must be reported at mount time")
		}
	})
	t.Run("migration applied", func(t *testing.T) {
		if err := j.Ready(ctx, auditDB(t, 2)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("each audit privilege is necessary", func(t *testing.T) {
		admin := auditDB(t, 5)
		role := "mbr_gw_" + randomHex(4)
		var dbName string
		if err := admin.QueryRow(`SELECT current_database()`).Scan(&dbName); err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{
			`CREATE ROLE ` + role + ` LOGIN PASSWORD 'pw'`,
			`GRANT USAGE ON SCHEMA public TO ` + role,
			`GRANT SELECT ON audit_events TO ` + role,
			`GRANT SELECT, INSERT, UPDATE ON audit_denial_windows TO ` + role,
		} {
			if _, err := admin.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		u, err := url.Parse(adminDSN)
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword(role, "pw")
		u.Path = "/" + dbName
		gw, err := sql.Open("pgx", u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { gw.Close() })

		if err := j.Ready(ctx, gw); err == nil {
			t.Fatal("a role that cannot INSERT must be reported at mount time")
		}
		if _, err := admin.Exec(`GRANT INSERT ON audit_events TO ` + role); err != nil {
			t.Fatal(err)
		}
		if err := j.Ready(ctx, gw); err != nil {
			t.Fatal(err)
		}

		for _, grant := range []string{
			"SELECT ON audit_events",
			"SELECT ON audit_denial_windows",
			"INSERT ON audit_denial_windows",
			"UPDATE ON audit_denial_windows",
		} {
			t.Run("missing "+grant, func(t *testing.T) {
				if _, err := admin.Exec("REVOKE " + grant + " FROM " + role); err != nil {
					t.Fatal(err)
				}
				if err := j.Ready(ctx, gw); err == nil {
					t.Errorf("accepted role without %s", grant)
				}
				if _, err := admin.Exec("GRANT " + grant + " TO " + role); err != nil {
					t.Fatal(err)
				}
			})
		}

		// And the whole service works with exactly that least privilege on the journal.
		for _, q := range []string{
			`GRANT SELECT, INSERT, UPDATE, DELETE ON memberships TO ` + role,
			`GRANT SELECT, UPDATE ON tenants, users TO ` + role,
			`GRANT SELECT ON external_references TO ` + role,
		} {
			if _, err := admin.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		svc, err := NewService(gw, active, provision.PolicyBoth, WithJournal(j))
		if err != nil {
			t.Fatal(err)
		}
		f := fixture{t: t, db: admin}
		owner, _ := f.user()
		m, _ := f.user()
		g := f.group(owner)
		f.member(g, m, access.RoleMember)
		if _, err := svc.ChangeRole(ctx, owner, g, m, access.RoleReader); err != nil {
			t.Fatalf("a role with INSERT and SELECT on the journal must be enough: %v", err)
		}
		if len(f.events()) != 1 {
			t.Fatalf("events = %+v", f.events())
		}
	})
}

// Through the mounted handler: nothing a request carries reaches the journal,
// and the owners of the tenant can read the trace with the audit reader.
func TestAuditThroughTheMountedHandler(t *testing.T) {
	db := auditDB(t, 20)
	var who httpapi.Identity
	h, err := NewPostgresHandler(Config{DB: db, Sessions: sessionAs{current: &who}, Policy: provision.PolicyBoth,
		Journal: NewAuditJournal(AuditJournalOptions{})})
	if err != nil {
		t.Fatal(err)
	}
	a := api{t: t, h: h}
	f := fixture{t: t, db: db}
	owner, _ := f.user()
	m, _ := f.user()
	g := f.realGroup(owner)
	f.member(g, m, access.RoleMember)

	who = identityOf(owner)
	res := a.do("PATCH", "/v1/tenants/"+g.String()+"/members/"+m.String(), `{"role":"reader"}`,
		"Cookie", "session=SECRET-COOKIE", "Authorization", "Bearer SECRET-TOKEN",
		"X-Request-Id", "SECRET-CLIENT-ID", "User-Agent", "SECRET-AGENT", "X-Forwarded-For", "203.0.113.9")
	if res.status != 200 {
		t.Fatalf("%d %s", res.status, res.body)
	}
	requestID := res.header.Get("X-Request-Id")

	var dump string
	if err := db.QueryRow(`SELECT coalesce(string_agg(t::text, E'\n'), '') FROM audit_events t`).Scan(&dump); err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"SECRET", testIssuer, "sub-" + owner.String(), "203.0.113.9", "Bearer", "session="} {
		if strings.Contains(dump, leaked) {
			t.Fatalf("the journal holds %q:\n%s", leaked, dump)
		}
	}

	// The owners read it back through the audit reader, correlated to the response.
	store, err := auditpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	logger, err := audit.NewLogger(store, audit.LoggerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	src, err := auditpg.NewMembershipSource(db)
	if err != nil {
		t.Fatal(err)
	}
	rd, err := audit.NewReader(audit.ReaderOptions{Store: store, Authorizer: audit.NewMembershipAuthorizer(src), Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	page, err := rd.List(context.Background(), owner, audit.Query{Tenant: g, Operation: audit.Operation("membership.change_role"), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Events) != 1 {
		t.Fatalf("events = %+v", page.Events)
	}
	e := page.Events[0]
	if e.Correlation.String() != requestID || e.Actor != owner || e.Outcome != audit.OutcomeAllow ||
		e.PreviousRole != access.RoleMember || e.NewRole != access.RoleReader || e.Resource.ID != m.String() {
		t.Fatalf("event = %+v (request id %s)", e, requestID)
	}
	if _, err := rd.List(context.Background(), m, audit.Query{Tenant: g, Limit: 10}); !errors.Is(err, audit.ErrForbidden) {
		t.Fatalf("a plain member must not read the journal, got %v", err)
	}
}

func TestNewPostgresHandlerRefusesAJournalWithoutItsMigration(t *testing.T) {
	db := testDB(t, 3) // 0001 and 0002 only
	cfg := Config{DB: db, Sessions: sessions{}, Policy: provision.PolicyBoth}
	if _, err := NewPostgresHandler(cfg); err != nil {
		t.Fatalf("without a journal the migration 0027 is not needed: %v", err)
	}
	cfg.Journal = NewAuditJournal(AuditJournalOptions{})
	if h, err := NewPostgresHandler(cfg); err == nil || h != nil {
		t.Fatal("an enabled journal on a database without 0027 must stop the mount")
	}
}

// Group synchronization (#11) keeps the real journal consistent: the role
// traced for a change is the one of the manual row, a refusal to list is
// written like the other refusals, and a successful list writes nothing.
func TestAuditJournalWithGroupSync(t *testing.T) {
	migrations := append(append([]string{}, syncMigrationPaths...), auditMigration, auditDenialMigration)
	db := newDB(t, 5, migrations...)
	svc, err := NewService(db, active, provision.PolicyBoth, WithGroupSync(), WithJournal(NewAuditJournal(AuditJournalOptions{})))
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{t: t, db: db}
	ctx := context.Background()
	owner, _ := f.user()
	reader, _ := f.user()
	both, _ := f.user()
	g := f.group(owner)
	f.member(g, reader, access.RoleReader)
	f.member(g, both, access.RoleReader)
	f.synced(g, both, access.RoleAdmin, live)

	if _, err := svc.ChangeRole(ctx, owner, g, both, access.RoleMember); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.List(ctx, owner, g); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.List(ctx, reader, g); reasonOf(t, err) != access.ReasonRoleNotPermitted {
		t.Fatalf("reader list: %v", err)
	}
	if err := svc.Remove(ctx, owner, g, owner); err == nil {
		t.Fatal("an owner cannot remove themselves")
	}

	ev := f.events()
	if len(ev) != 3 {
		t.Fatalf("events = %+v, want the change, the refused list and the refused removal", ev)
	}
	if e := ev[0]; e.Operation != "membership.change_role" || e.Outcome != "allow" || e.Previous != "reader" || e.New != "member" || e.ResourceID != both.String() {
		t.Fatalf("change role event = %+v", e)
	}
	if e := ev[1]; e.Operation != "membership.list" || e.Outcome != "deny" || e.Reason != "role_not_permitted" ||
		e.Actor != reader.String() || e.Tenant != g.String() || e.ResourceType != "tenant" || e.ResourceID != g.String() ||
		e.Previous != "" || e.New != "" {
		t.Fatalf("list refusal event = %+v", e)
	}
}

// A refusal repeated by one account is one event and a count: the journal of
// the group does not fill up, and nothing is lost.
func TestAuditRepeatedRefusalsAreBoundedAndCounted(t *testing.T) {
	m := &audit.Counters{}
	svc, f := newAuditedService(t, 30, AuditJournalOptions{Metrics: m})
	ctx := context.Background()
	owner, _ := f.user()
	member, _ := f.user()
	other, _ := f.user()
	g := f.group(owner)
	other2 := f.group(other)
	f.member(g, member, access.RoleMember)

	const n = 60
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each call names another target: the target is not part of the key.
			if _, err := svc.Add(ctx, member, g, mustUser(t, newUUID()), access.RoleReader); !errors.Is(err, ErrForbidden) {
				t.Errorf("got %v", err)
			}
		}()
	}
	wg.Wait()
	if ev := f.events(); len(ev) != 1 || ev[0].Operation != "membership.add" || ev[0].Outcome != "deny" || ev[0].Actor != member.String() {
		t.Fatalf("events = %+v, want the first refusal only", ev)
	}
	if got := f.counted(); got != n-1 {
		t.Fatalf("counted = %d, want %d", got, n-1)
	}
	if s := m.Snapshot(); s.DenialsRecorded != 1 || s.DenialsAggregated != n-1 || s.WriteFailuresDeny != 0 {
		t.Fatalf("metrics = %+v", s)
	}

	// Other accounts, other groups, other actions keep their own first trace.
	if err := svc.Remove(ctx, member, g, owner); !errors.Is(err, ErrForbidden) { // another action
		t.Fatal(err)
	}
	newcomer, _ := f.user()
	if _, err := svc.Add(ctx, other, other2, newcomer, access.RoleReader); err != nil { // allowed in their own group
		t.Fatal(err)
	}
	if _, err := svc.Add(ctx, other, g, mustUser(t, newUUID()), access.RoleReader); !errors.Is(err, ErrForbidden) { // a stranger
		t.Fatal(err)
	}
	if _, err := svc.Add(ctx, member, other2, mustUser(t, newUUID()), access.RoleReader); !errors.Is(err, ErrForbidden) { // same account, another group
		t.Fatal(err)
	}
	if got := len(f.events()); got != 5 {
		t.Fatalf("events = %d, want 5 (the first refusal, a removal, an allowed add, two other refusals)", got)
	}
}

// Every allowed mutation keeps its own row, in its own transaction, however
// many there are and whatever the refusals around them.
func TestAuditAllowedMutationsAreNeverAggregated(t *testing.T) {
	svc, f := newAuditedService(t, 6, AuditJournalOptions{})
	ctx := context.Background()
	owner, _ := f.user()
	g := f.group(owner)
	var added []access.UserID
	for i := 0; i < 5; i++ {
		u, _ := f.user()
		added = append(added, u)
		if _, err := svc.Add(ctx, owner, g, u, access.RoleReader); err != nil {
			t.Fatal(err)
		}
		// A refusal between two identical allowed changes must not merge them.
		if _, err := svc.Add(ctx, added[0], g, mustUser(t, newUUID()), access.RoleReader); !errors.Is(err, ErrForbidden) {
			t.Fatal(err)
		}
	}
	allow, deny := 0, 0
	for _, e := range f.events() {
		switch e.Outcome {
		case "allow":
			allow++
		case "deny":
			deny++
		}
	}
	if allow != 5 || deny != 1 || f.counted() != 4 {
		t.Fatalf("allow=%d deny=%d counted=%d, want 5, 1 and 4", allow, deny, f.counted())
	}
}

// The refusal is the same, and the journal failure is a failed write, never a
// counted refusal.
func TestAuditRefusalIsUnchangedWhenTheCountersFail(t *testing.T) {
	m := &audit.Counters{}
	var logs syncBuffer
	svc, f := newAuditedService(t, 3, AuditJournalOptions{Metrics: m, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	ctx := context.Background()
	owner, _ := f.user()
	member, _ := f.user()
	g := f.group(owner)
	f.member(g, member, access.RoleMember)
	target := mustUser(t, newUUID())

	_, healthy := svc.Add(ctx, member, g, target, access.RoleReader)
	if _, err := f.db.Exec(`ALTER TABLE audit_denial_windows RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	_, broken := svc.Add(ctx, member, g, target, access.RoleReader)
	if healthy == nil || broken == nil || healthy.Error() != broken.Error() || !errors.Is(broken, ErrForbidden) {
		t.Fatalf("refusals differ: %v / %v", healthy, broken)
	}
	if s := m.Snapshot(); s.DenialsRecorded != 1 || s.DenialsAggregated != 0 || s.WriteFailuresDeny != 1 {
		t.Fatalf("metrics = %+v", s)
	}
	// The counters serve refusals only: an allowed change keeps its own row,
	// committed with the change, while they are down.
	newcomer, _ := f.user()
	if _, err := svc.Add(ctx, owner, g, newcomer, access.RoleReader); err != nil {
		t.Fatalf("an allowed change depends on the counters: %v", err)
	}
	if ev := f.events(); len(ev) != 2 || ev[1].Outcome != "allow" || ev[1].ResourceID != newcomer.String() {
		t.Fatalf("events = %+v, want the first refusal and the allowed change", ev)
	}
	_, _ = f.db.Exec(`ALTER TABLE gone RENAME TO audit_denial_windows`)
	if strings.Contains(logs.String(), "gone") || strings.Contains(logs.String(), target.String()) {
		t.Fatalf("log leaks: %q", logs.String())
	}
}

func TestAuditReadinessNeedsTheCounters(t *testing.T) {
	ctx := context.Background()
	j := NewAuditJournal(AuditJournalOptions{})
	db := newDB(t, 2, append(append([]string{}, migrationPaths...), auditMigration)...) // 0027 without 0046
	if err := j.Ready(ctx, db); err == nil {
		t.Fatal("a database without migration 0046 must stop the mount")
	}
}
