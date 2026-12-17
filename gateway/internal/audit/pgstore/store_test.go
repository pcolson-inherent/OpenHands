package pgstore_test

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/audittest"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

var ctx = context.Background()

func newStore(t testing.TB) *pgstore.Store {
	t.Helper()
	s, _ := newStoreDB(t)
	return s
}

// newStoreDB also returns the pool, for the checks that look under the store.
func newStoreDB(t testing.TB) (*pgstore.Store, *sql.DB) {
	t.Helper()
	db := openDB(t, 8)
	s, err := pgstore.New(db)
	if err != nil {
		t.Fatal(err)
	}
	return s, db
}

// The PostgreSQL store honours the contract the in-memory store follows. The
// suite itself is the one of the audit package, unchanged.
func TestStoreHonoursTheContractSuite(t *testing.T) {
	requirePostgres(t)
	audittest.RunStoreSuite(t, func(tb testing.TB) audittest.Store { return newStore(tb) })
}

func TestConstructorsRefuseNil(t *testing.T) {
	if _, err := pgstore.New(nil); err == nil {
		t.Error("New(nil) accepted")
	}
	if _, err := pgstore.NewAppender(nil); err == nil {
		t.Error("NewAppender(nil) accepted")
	}
	if _, err := pgstore.NewMembershipSource(nil); err == nil {
		t.Error("NewMembershipSource(nil) accepted")
	}
}

func TestAppendRoundTripsEveryField(t *testing.T) {
	s := newStore(t)
	at := time.Date(2026, 3, 4, 5, 6, 7, 123456000, time.UTC)
	e := audit.Event{
		ID:   "11111111-1111-4111-8111-111111111111",
		Time: at,
		Entry: audit.Entry{
			Correlation:  mustCorr(t, corrHex),
			Actor:        mustUser(t, aliceID),
			Tenant:       mustTenant(t, tenantAID),
			Operation:    audit.Operation(access.ActionMembershipChangeRole),
			Outcome:      audit.OutcomeAllow,
			Reason:       access.ReasonAllowed,
			Resource:     audit.Resource{Type: audit.ResourceMembership, ID: bobID},
			PreviousRole: access.RoleAdmin,
			NewRole:      access.RoleMember,
		},
	}
	noRoles := event(t, tenantAID, aliceID, at.Add(-time.Hour))
	noRoles.Resource = audit.Resource{Type: audit.ResourceTenant} // no resource id
	for _, ev := range []audit.Event{e, noRoles} {
		if err := s.Append(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}

	p, err := s.Query(ctx, audit.Query{Tenant: e.Tenant, Limit: 10})

	if err != nil || len(p.Events) != 2 {
		t.Fatalf("%v, %+v", err, p)
	}
	for i, want := range []audit.Event{e, noRoles} {
		got := p.Events[i]
		if !reflect.DeepEqual(got, want) {
			t.Errorf("event %d does not round trip:\n got %+v\nwant %+v", i, got, want)
		}
		if got.Time.Location() != time.UTC {
			t.Errorf("event %d time is not UTC: %v", i, got.Time.Location())
		}
	}
}

func TestAppendTruncatesToTheMicrosecondTheDatabaseKeeps(t *testing.T) {
	s := newStore(t)
	e := event(t, tenantAID, aliceID, time.Date(2026, 1, 1, 0, 0, 0, 999999999, time.UTC))
	if err := s.Append(ctx, e); err != nil {
		t.Fatal(err)
	}
	p, err := s.Query(ctx, audit.Query{Tenant: e.Tenant, Limit: 1})
	if err != nil || len(p.Events) != 1 {
		t.Fatalf("%v, %+v", err, p)
	}
	if want := e.Time.Truncate(time.Microsecond); !p.Events[0].Time.Equal(want) {
		t.Fatalf("time %v, want %v", p.Events[0].Time, want)
	}
}

// Every operation, outcome and reason the audit package can produce must pass
// the database constraints, so that the Go sets and the schema cannot drift.
func TestDatabaseAcceptsEverythingTheAuditPackageProduces(t *testing.T) {
	s := newStore(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	ops := []audit.Operation{audit.OpAuditRead}
	for _, a := range access.Actions() {
		ops = append(ops, audit.Operation(a))
	}
	for _, op := range ops {
		e := event(t, tenantAID, aliceID, at)
		e.Operation = op
		if err := s.Append(ctx, e); err != nil {
			t.Errorf("operation %q: %v", op, err)
		}
	}
	for _, r := range []access.Reason{
		access.ReasonUnknownAction, access.ReasonInvalidRequest, access.ReasonInvalidActor, access.ReasonInvalidTenant,
		access.ReasonTenantMismatch, access.ReasonNotMember, access.ReasonMembershipMismatch, access.ReasonPersonalPrivate,
		access.ReasonPersonalUnsupported, access.ReasonTenantArchived, access.ReasonRoleNotPermitted,
		access.ReasonSessionPrivate, access.ReasonCreatorOnly, access.ReasonInvalidShare, access.ReasonRoleChangeDenied,
		access.ReasonKagentUnavailable, access.ReasonKagentDenied,
		audit.ReasonOther, audit.ReasonAuditForbidden, audit.ReasonAuthorizerUnavailable,
	} {
		e := event(t, tenantAID, aliceID, at)
		e.Reason = r
		if err := s.Append(ctx, e); err != nil {
			t.Errorf("reason %q: %v", r, err)
		}
	}
	for _, rt := range []audit.ResourceType{audit.ResourceTenant, audit.ResourceMembership, audit.ResourceAgent, audit.ResourceSession, audit.ResourceAuditLog} {
		e := event(t, tenantAID, aliceID, at)
		e.Resource.Type = rt
		if err := s.Append(ctx, e); err != nil {
			t.Errorf("resource type %q: %v", rt, err)
		}
	}
	for _, op := range []access.Action{access.ActionMembershipAdd, access.ActionMembershipRemove, access.ActionOwnershipTransfer} {
		for _, role := range []access.Role{access.RoleOwner, access.RoleAdmin, access.RoleMember, access.RoleReader} {
			e := event(t, tenantAID, aliceID, at)
			e.Operation, e.PreviousRole, e.NewRole = audit.Operation(op), role, role
			if err := s.Append(ctx, e); err != nil {
				t.Errorf("%s with role %q: %v", op, role, err)
			}
		}
	}
}

// The journal has no field in which a prompt, a token or a secret could be
// written: whatever does not fit a type is refused, and nothing is stored.
func TestAppendRefusesAnythingThatIsNotTyped(t *testing.T) {
	const canary = "sk-canary-0123456789"
	s, db := newStoreDB(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mod := func(f func(*audit.Event)) audit.Event {
		e := event(t, tenantAID, aliceID, at)
		f(&e)
		return e
	}
	cases := map[string]audit.Event{
		"free text operation":        mod(func(e *audit.Event) { e.Operation = audit.Operation("Bearer " + canary) }),
		"unknown operation":          mod(func(e *audit.Event) { e.Operation = "session.hack" }),
		"empty operation":            mod(func(e *audit.Event) { e.Operation = "" }),
		"free text reason":           mod(func(e *audit.Event) { e.Reason = access.Reason("password=" + canary) }),
		"unknown reason":             mod(func(e *audit.Event) { e.Reason = "unexpected_code" }),
		"reason with spaces":         mod(func(e *audit.Event) { e.Reason = "not allowed because of the prompt" }),
		"empty reason":               mod(func(e *audit.Event) { e.Reason = "" }),
		"unknown outcome":            mod(func(e *audit.Event) { e.Outcome = "maybe" }),
		"allow with a refusal code":  mod(func(e *audit.Event) { e.Outcome = audit.OutcomeAllow }),
		"deny with the allowed code": mod(func(e *audit.Event) { e.Reason = access.ReasonAllowed }),
		"unknown resource type":      mod(func(e *audit.Event) { e.Resource.Type = "prompt" }),
		"resource id that is text":   mod(func(e *audit.Event) { e.Resource.ID = canary }),
		"upper case resource id":     mod(func(e *audit.Event) { e.Resource.ID = strings.ToUpper(sessionID) }),
		"zero correlation":           mod(func(e *audit.Event) { e.Correlation = audit.CorrelationID{} }),
		"zero actor":                 mod(func(e *audit.Event) { e.Actor = access.UserID{} }),
		"zero tenant":                mod(func(e *audit.Event) { e.Tenant = tenant.ID{} }),
		"zero time":                  mod(func(e *audit.Event) { e.Time = time.Time{} }),
		"id that is not a uuid":      mod(func(e *audit.Event) { e.ID = canary }),
		"empty id":                   mod(func(e *audit.Event) { e.ID = "" }),
		"roles on a session read":    mod(func(e *audit.Event) { e.NewRole = access.RoleAdmin }),
		"unknown role": mod(func(e *audit.Event) {
			e.Operation, e.NewRole = audit.Operation(access.ActionMembershipAdd), "superuser"
		}),
	}
	for name, e := range cases {
		if err := s.Append(ctx, e); !errors.Is(err, audit.ErrInvalidEntry) {
			t.Errorf("%s: got %v, want ErrInvalidEntry", name, err)
		}
	}
	if n := count(t, db, "audit_events"); n != 0 {
		t.Fatalf("%d refused events were stored", n)
	}
}

// The database refuses the same states by itself, whoever writes the row, so a
// second writer cannot put free text in the journal either.
func TestSchemaRefusesUntypedRows(t *testing.T) {
	db := openDB(t, 4)
	const nilUUID = "00000000-0000-0000-0000-000000000000"
	insert := func(set map[string]string) string {
		cols := map[string]string{
			"id": "'11111111-1111-4111-8111-111111111111'", "occurred_at": "now()", "tenant_id": "'" + tenantAID + "'",
			"actor_id": "'" + aliceID + "'", "correlation_id": "'" + corrHex + "'", "operation": "'session.read'",
			"outcome": "'deny'", "reason": "'session_private'", "resource_type": "'session'", "resource_id": "NULL",
			"previous_role": "NULL", "new_role": "NULL",
		}
		for k, v := range set {
			cols[k] = v
		}
		var names, vals []string
		for k, v := range cols {
			names, vals = append(names, k), append(vals, v)
		}
		return "INSERT INTO audit_events (" + strings.Join(names, ",") + ") VALUES (" + strings.Join(vals, ",") + ")"
	}
	if _, err := db.Exec(insert(nil)); err != nil {
		t.Fatalf("the reference row is refused: %v", err)
	}
	cases := map[string]map[string]string{
		"nil tenant":               {"id": "'22222222-2222-4222-8222-222222222222'", "tenant_id": "'" + nilUUID + "'"},
		"nil actor":                {"id": "'22222222-2222-4222-8222-222222222222'", "actor_id": "'" + nilUUID + "'"},
		"free text correlation":    {"id": "'22222222-2222-4222-8222-222222222222'", "correlation_id": "'Bearer eyJhbGciOi'"},
		"short correlation":        {"id": "'22222222-2222-4222-8222-222222222222'", "correlation_id": "'abc'"},
		"free text operation":      {"id": "'22222222-2222-4222-8222-222222222222'", "operation": "'please summarise my prompt'"},
		"unknown operation":        {"id": "gen_random_uuid()", "operation": "'session.unknown'"},
		"unknown reason":           {"id": "gen_random_uuid()", "reason": "'unexpected_code'"},
		"upper case operation":     {"id": "'22222222-2222-4222-8222-222222222222'", "operation": "'Session.Read'"},
		"long operation":           {"id": "'22222222-2222-4222-8222-222222222222'", "operation": "'" + strings.Repeat("a", 60) + ".read'"},
		"unknown outcome":          {"id": "'22222222-2222-4222-8222-222222222222'", "outcome": "'perhaps'"},
		"free text reason":         {"id": "'22222222-2222-4222-8222-222222222222'", "reason": "'token abc'"},
		"long reason":              {"id": "'22222222-2222-4222-8222-222222222222'", "reason": "'" + strings.Repeat("a", 49) + "'"},
		"allow without allowed":    {"id": "'22222222-2222-4222-8222-222222222222'", "outcome": "'allow'"},
		"deny with allowed":        {"id": "'22222222-2222-4222-8222-222222222222'", "reason": "'allowed'"},
		"unknown resource type":    {"id": "'22222222-2222-4222-8222-222222222222'", "resource_type": "'prompt'"},
		"unknown role":             {"id": "'22222222-2222-4222-8222-222222222222'", "operation": "'membership.add'", "new_role": "'root'"},
		"role on a session read":   {"id": "'22222222-2222-4222-8222-222222222222'", "new_role": "'admin'"},
		"previous role on session": {"id": "'22222222-2222-4222-8222-222222222222'", "previous_role": "'admin'"},
		"null time":                {"id": "'22222222-2222-4222-8222-222222222222'", "occurred_at": "NULL"},
		"null operation":           {"id": "'22222222-2222-4222-8222-222222222222'", "operation": "NULL"},
		"duplicate id":             {},
	}
	for name, set := range cases {
		if _, err := db.Exec(insert(set)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if n := count(t, db, "audit_events"); n != 1 {
		t.Fatalf("%d rows, want the reference row only", n)
	}
	var cols []string
	rows, err := db.Query(`SELECT column_name FROM information_schema.columns WHERE table_name = 'audit_events' AND data_type NOT IN ('uuid', 'timestamp with time zone', 'text')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var c string
		_ = rows.Scan(&c)
		cols = append(cols, c)
	}
	if len(cols) != 0 {
		t.Errorf("columns of an untyped kind (json, bytea, array...): %v", cols)
	}
}

func TestAppendDoesNotLeakTheStoredValuesInErrors(t *testing.T) {
	s := newStore(t)
	e := event(t, tenantAID, aliceID, time.Now())
	e.Reason = "password=hunter2-canary"
	err := s.Append(ctx, e)
	if !errors.Is(err, audit.ErrInvalidEntry) || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("got %v", err)
	}
}

// Append works in the transaction of the caller, on the same terms as on the
// pool: the event commits or rolls back with the caller's own change.
func TestAppendInACallersTransaction(t *testing.T) {
	db := openDB(t, 8)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	other := mustTenant(t, tenantAID)

	t.Run("commit keeps the event", func(t *testing.T) {
		tx, _ := db.BeginTx(ctx, nil)
		a, err := pgstore.NewAppender(tx)
		if err != nil {
			t.Fatal(err)
		}
		e := event(t, tenantAID, aliceID, at)
		if err := a.Append(ctx, e); err != nil {
			t.Fatal(err)
		}
		st, _ := pgstore.New(db)
		if p, _ := st.Query(ctx, audit.Query{Tenant: other, Limit: 10}); len(p.Events) != 0 {
			t.Fatal("an uncommitted event is visible to another connection")
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if p, err := st.Query(ctx, audit.Query{Tenant: other, Limit: 10}); err != nil || len(p.Events) != 1 {
			t.Fatalf("%v, %+v", err, p)
		}
	})

	t.Run("rollback drops the event with the caller's change", func(t *testing.T) {
		mustExec(t, db, `CREATE TABLE IF NOT EXISTS business (n int)`)
		tx, _ := db.BeginTx(ctx, nil)
		a, _ := pgstore.NewAppender(tx)
		if _, err := tx.ExecContext(ctx, `INSERT INTO business VALUES (1)`); err != nil {
			t.Fatal(err)
		}
		if err := a.Append(ctx, event(t, tenantBID, bobID, at)); err != nil {
			t.Fatal(err)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		st, _ := pgstore.New(db)
		p, _ := st.Query(ctx, audit.Query{Tenant: mustTenant(t, tenantBID), Limit: 10})
		if len(p.Events) != 0 || count(t, db, "business") != 0 {
			t.Fatalf("rollback left %d events, %d rows", len(p.Events), count(t, db, "business"))
		}
	})

	t.Run("a duplicate does not poison the transaction", func(t *testing.T) {
		tx, _ := db.BeginTx(ctx, nil)
		defer tx.Rollback()
		a, _ := pgstore.NewAppender(tx)
		e := event(t, tenantAID, aliceID, at)
		if err := a.Append(ctx, e); err != nil {
			t.Fatal(err)
		}
		if err := a.Append(ctx, e); !errors.Is(err, audit.ErrDuplicate) {
			t.Fatalf("got %v, want ErrDuplicate", err)
		}
		// The transaction is still usable.
		if err := a.Append(ctx, event(t, tenantAID, aliceID, at)); err != nil {
			t.Fatalf("append after a duplicate: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit after a duplicate: %v", err)
		}
	})

	t.Run("a refused event does not poison the transaction", func(t *testing.T) {
		tx, _ := db.BeginTx(ctx, nil)
		defer tx.Rollback()
		a, _ := pgstore.NewAppender(tx)
		bad := event(t, tenantAID, aliceID, at)
		bad.Reason = "free text"
		if err := a.Append(ctx, bad); !errors.Is(err, audit.ErrInvalidEntry) {
			t.Fatal(err)
		}
		if err := a.Append(ctx, event(t, tenantAID, aliceID, at)); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	})
}

// The same entry cannot be recorded twice by two writers at once: exactly one
// wins and the other is told it is a duplicate.
func TestConcurrentAppendOfOneIDHasOneWinner(t *testing.T) {
	s := newStore(t)
	e := event(t, tenantAID, aliceID, time.Now())
	const writers = 16
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		go func() { errs <- s.Append(ctx, e) }()
	}
	var ok, dup int
	for i := 0; i < writers; i++ {
		switch err := <-errs; {
		case err == nil:
			ok++
		case errors.Is(err, audit.ErrDuplicate):
			dup++
		default:
			t.Fatal(err)
		}
	}
	if ok != 1 || dup != writers-1 {
		t.Fatalf("%d winners, %d duplicates", ok, dup)
	}
}

// A store that cannot reach the database fails: it never returns an empty page
// or a success. The callers (Logger, Reader) turn that into ErrUnavailable.
func TestAFailingDatabaseIsAnErrorNotAnEmptyAnswer(t *testing.T) {
	db := openDB(t, 2)
	s, _ := pgstore.New(db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(ctx, event(t, tenantAID, aliceID, time.Now())); err == nil || errors.Is(err, audit.ErrDuplicate) || errors.Is(err, audit.ErrInvalidEntry) {
		t.Errorf("Append: %v", err)
	}
	if _, err := s.Query(ctx, audit.Query{Tenant: mustTenant(t, tenantAID), Limit: 1}); err == nil || errors.Is(err, audit.ErrInvalidQuery) {
		t.Errorf("Query: %v", err)
	}
	if _, err := s.DeleteBefore(ctx, time.Now()); err == nil {
		t.Error("DeleteBefore succeeded")
	}
}

func TestACancelledContextIsNotAnEmptyAnswer(t *testing.T) {
	s := newStore(t)
	c, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.Append(c, event(t, tenantAID, aliceID, time.Now())); !errors.Is(err, context.Canceled) {
		t.Errorf("Append: %v", err)
	}
	if _, err := s.Query(c, audit.Query{Tenant: mustTenant(t, tenantAID), Limit: 1}); !errors.Is(err, context.Canceled) {
		t.Errorf("Query: %v", err)
	}
}
