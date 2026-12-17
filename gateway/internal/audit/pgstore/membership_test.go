package pgstore_test

import (
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/pgstore"
)

// seedAccount inserts an account with its mandatory external reference.
func seedAccount(t testing.TB, db *sql.DB, id string) {
	t.Helper()
	mustExec(t, db, `BEGIN;
		INSERT INTO users (id) VALUES ('`+id+`');
		INSERT INTO external_references (user_id, issuer, subject) VALUES ('`+id+`', 'https://idp.test', 'sub-`+id+`');
		COMMIT;`)
}

// seedGroup inserts a group tenant owned by owner.
func seedGroup(t testing.TB, db *sql.DB, tenantID, owner string) {
	t.Helper()
	mustExec(t, db, `BEGIN;
		INSERT INTO tenants (id, kind) VALUES ('`+tenantID+`', 'group');
		INSERT INTO memberships (tenant_id, user_id, role) VALUES ('`+tenantID+`', '`+owner+`', 'owner');
		COMMIT;`)
}

func setMembership(t testing.TB, db *sql.DB, tenantID, user string, role access.Role) {
	t.Helper()
	mustExec(t, db, `INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id, user_id) DO UPDATE SET role = EXCLUDED.role`, tenantID, user, string(role))
}

func TestMembershipSourceReadsTheAuthoritativeRow(t *testing.T) {
	db := openIdentityDB(t, 4)
	for _, u := range []string{aliceID, bobID, carolID, daveID} {
		seedAccount(t, db, u)
	}
	seedGroup(t, db, tenantAID, aliceID)
	seedGroup(t, db, tenantBID, daveID)
	setMembership(t, db, tenantAID, bobID, access.RoleAdmin)
	setMembership(t, db, tenantAID, carolID, access.RoleReader)
	src, err := pgstore.NewMembershipSource(db)
	if err != nil {
		t.Fatal(err)
	}
	tA := mustTenant(t, tenantAID)

	for _, c := range []struct {
		name  string
		ten   string
		actor string
		want  access.Role
	}{
		{"owner", tenantAID, aliceID, access.RoleOwner},
		{"admin", tenantAID, bobID, access.RoleAdmin},
		{"reader", tenantAID, carolID, access.RoleReader},
		{"owner of the other tenant", tenantBID, daveID, access.RoleOwner},
		{"not a member", tenantAID, daveID, ""},
		{"member of another tenant only", tenantBID, aliceID, ""},
		{"unknown account", tenantAID, "99999999-9999-4999-8999-999999999999", ""},
	} {
		m, err := src.Membership(ctx, mustTenant(t, c.ten), mustUser(t, c.actor))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.want == "" {
			if m != nil {
				t.Errorf("%s: got %+v, want no membership", c.name, m)
			}
			continue
		}
		if m == nil || m.Role != c.want || m.TenantID.String() != c.ten || m.UserID.String() != c.actor {
			t.Errorf("%s: got %+v, want role %s", c.name, m, c.want)
		}
	}
	// Reads are never cached: a change is seen at once.
	setMembership(t, db, tenantAID, bobID, access.RoleMember)
	if m, _ := src.Membership(ctx, tA, mustUser(t, bobID)); m == nil || m.Role != access.RoleMember {
		t.Fatalf("stale membership: %+v", m)
	}
	mustExec(t, db, `DELETE FROM memberships WHERE tenant_id = $1 AND user_id = $2`, tenantAID, bobID)
	if m, _ := src.Membership(ctx, tA, mustUser(t, bobID)); m != nil {
		t.Fatalf("a removed membership is still returned: %+v", m)
	}
}

func TestMembershipSourceRefusesZeroIdentifiersAndFailsClosed(t *testing.T) {
	db := openIdentityDB(t, 2)
	src, _ := pgstore.NewMembershipSource(db)
	if _, err := src.Membership(ctx, mustTenant(t, tenantAID), access.UserID{}); err == nil {
		t.Error("a zero actor was queried")
	}
	if m, err := src.Membership(ctx, mustTenant(t, tenantAID), mustUser(t, aliceID)); err != nil || m != nil {
		t.Errorf("%+v, %v", m, err)
	}
	db.Close()
	if m, err := src.Membership(ctx, mustTenant(t, tenantAID), mustUser(t, aliceID)); err == nil || m != nil {
		t.Errorf("a database failure is not an error: %+v, %v", m, err)
	}
}

// Inside the caller's transaction the source sees the caller's own change, so
// that a role change and the check that follows it agree.
func TestMembershipSourceInACallersTransaction(t *testing.T) {
	db := openIdentityDB(t, 4)
	seedAccount(t, db, aliceID)
	seedAccount(t, db, bobID)
	seedGroup(t, db, tenantAID, aliceID)
	setMembership(t, db, tenantAID, bobID, access.RoleAdmin)
	tx, _ := db.BeginTx(ctx, nil)
	defer tx.Rollback()
	inTx, _ := pgstore.NewMembershipSource(tx)
	outside, _ := pgstore.NewMembershipSource(db)
	if _, err := tx.Exec(`UPDATE memberships SET role = 'reader' WHERE user_id = $1`, bobID); err != nil {
		t.Fatal(err)
	}

	mIn, _ := inTx.Membership(ctx, mustTenant(t, tenantAID), mustUser(t, bobID))
	mOut, _ := outside.Membership(ctx, mustTenant(t, tenantAID), mustUser(t, bobID))

	if mIn == nil || mIn.Role != access.RoleReader || mOut == nil || mOut.Role != access.RoleAdmin {
		t.Fatalf("in the transaction %+v, outside %+v", mIn, mOut)
	}
}

// journal wires a Reader over the PostgreSQL store, with the membership read
// from the same database and a clock the test moves.
type journal struct {
	t      *testing.T
	db     *sql.DB
	store  *pgstore.Store
	logger *audit.Logger
	reader *audit.Reader
	now    time.Time
	mu     sync.Mutex
	errs   []error
}

func newJournal(t *testing.T) *journal {
	t.Helper()
	db := openIdentityDB(t, 8)
	for _, u := range []string{aliceID, bobID, carolID, daveID} {
		seedAccount(t, db, u)
	}
	seedGroup(t, db, tenantAID, aliceID) // A: alice owner
	seedGroup(t, db, tenantBID, daveID)  // B: dave owner
	setMembership(t, db, tenantAID, carolID, access.RoleAdmin)
	setMembership(t, db, tenantBID, bobID, access.RoleAdmin)
	j := &journal{t: t, db: db, now: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	var err error
	if j.store, err = pgstore.New(db); err != nil {
		t.Fatal(err)
	}
	src, _ := pgstore.NewMembershipSource(db)
	clock := func() time.Time { j.mu.Lock(); defer j.mu.Unlock(); j.now = j.now.Add(time.Second); return j.now }
	onErr := func(err error) { j.mu.Lock(); j.errs = append(j.errs, err); j.mu.Unlock() }
	if j.logger, err = audit.NewLogger(j.store, audit.LoggerOptions{Clock: clock, OnError: onErr}); err != nil {
		t.Fatal(err)
	}
	if j.reader, err = audit.NewReader(audit.ReaderOptions{
		Store: j.store, Authorizer: audit.NewMembershipAuthorizer(src), Logger: j.logger, Clock: clock, OnError: onErr,
	}); err != nil {
		t.Fatal(err)
	}
	return j
}

func (j *journal) list(actor, ten string) (audit.Page, error) {
	return j.reader.List(ctx, mustUser(j.t, actor), audit.Query{Tenant: mustTenant(j.t, ten), Limit: 100})
}

func opsOf(p audit.Page) []string {
	var out []string
	for _, e := range p.Events {
		out = append(out, string(e.Operation)+"/"+string(e.Outcome)+"/"+string(e.Reason)+"/"+e.Actor.String()[:1])
	}
	return out
}

// A group administrator reads the journal of their own space and of no other.
func TestAGroupAdminCannotReadAnotherSpaceJournal(t *testing.T) {
	j := newJournal(t)
	corr := mustCorr(t, corrHex)
	seed := func(ten, actor string) {
		e := event(t, ten, actor, j.now).Entry
		e.Correlation = corr
		if _, err := j.logger.Record(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	seed(tenantAID, aliceID)
	seed(tenantBID, daveID)

	own, err := j.list(carolID, tenantAID) // carol: admin of A
	if err != nil {
		t.Fatalf("an admin cannot read their own space: %v", err)
	}
	for _, e := range own.Events {
		if e.Tenant.String() != tenantAID {
			t.Fatalf("A's journal holds an event of %s", e.Tenant)
		}
	}

	page, err := j.list(carolID, tenantBID)

	if !errors.Is(err, audit.ErrForbidden) || len(page.Events) != 0 {
		t.Fatalf("got %v, %+v; want ErrForbidden and nothing", err, page)
	}
	// The attempt is traced in the journal of the space it targeted, so that
	// B's administrators see it, and not in the journal of the requester.
	inB, err := j.list(daveID, tenantBID)
	if err != nil {
		t.Fatal(err)
	}
	var traced bool
	for _, e := range inB.Events {
		if e.Operation == audit.OpAuditRead && e.Outcome == audit.OutcomeDeny && e.Actor.String() == carolID && e.Reason == access.ReasonNotMember {
			traced = true
		}
	}
	if !traced {
		t.Fatalf("the refused read is not in B's journal: %v", opsOf(inB))
	}
	inA, _ := j.list(aliceID, tenantAID)
	for _, e := range inA.Events {
		if e.Outcome == audit.OutcomeDeny && e.Operation == audit.OpAuditRead {
			t.Fatalf("A's journal holds the refusal aimed at B: %+v", e)
		}
	}
	if len(j.errs) != 0 {
		t.Fatalf("errors reported: %v", j.errs)
	}
}

// A change of role, and a loss of access, apply at the very next read.
func TestARoleChangeOrARemovalTakesEffectAtTheNextRead(t *testing.T) {
	j := newJournal(t)
	if _, err := j.list(carolID, tenantAID); err != nil {
		t.Fatalf("admin refused: %v", err)
	}

	setMembership(t, j.db, tenantAID, carolID, access.RoleMember)
	if _, err := j.list(carolID, tenantAID); !errors.Is(err, audit.ErrForbidden) {
		t.Fatalf("a demoted member reads the journal: %v", err)
	}

	setMembership(t, j.db, tenantAID, carolID, access.RoleAdmin)
	if _, err := j.list(carolID, tenantAID); err != nil {
		t.Fatalf("a promoted admin is refused: %v", err)
	}

	mustExec(t, j.db, `DELETE FROM memberships WHERE tenant_id = $1 AND user_id = $2`, tenantAID, carolID)
	if _, err := j.list(carolID, tenantAID); !errors.Is(err, audit.ErrForbidden) {
		t.Fatalf("a removed member reads the journal: %v", err)
	}

	setMembership(t, j.db, tenantAID, carolID, access.RoleReader)
	if _, err := j.list(carolID, tenantAID); !errors.Is(err, audit.ErrForbidden) {
		t.Fatalf("a reader reads the journal: %v", err)
	}

	// Each outcome is in the journal of A with its closed reason code.
	got, err := j.list(aliceID, tenantAID)
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[access.Reason]int{}
	for _, e := range got.Events {
		if e.Actor.String() == carolID && e.Outcome == audit.OutcomeDeny {
			reasons[e.Reason]++
		}
	}
	if reasons[access.ReasonRoleNotPermitted] != 2 || reasons[access.ReasonNotMember] != 1 {
		t.Fatalf("the refusals are not traced with their reason: %v", reasons)
	}
}

// If the membership cannot be verified the read is refused as unavailable and
// the refusal is traced; there is no fallback to "allowed".
func TestAnUnverifiableMembershipRefusesTheRead(t *testing.T) {
	j := newJournal(t)
	mustExec(t, j.db, `ALTER TABLE memberships RENAME TO memberships_gone`)

	page, err := j.list(aliceID, tenantAID)

	if !errors.Is(err, audit.ErrUnavailable) || len(page.Events) != 0 {
		t.Fatalf("got %v, %+v", err, page)
	}
	mustExec(t, j.db, `ALTER TABLE memberships_gone RENAME TO memberships`)
	got, _ := j.list(aliceID, tenantAID)
	var traced bool
	for _, e := range got.Events {
		if e.Reason == audit.ReasonAuthorizerUnavailable && e.Outcome == audit.OutcomeDeny {
			traced = true
		}
	}
	if !traced {
		t.Fatalf("the unavailable refusal is not traced: %v", opsOf(got))
	}
}

// A role change is recorded in the transaction that changes the role: both
// happen or neither does, and the event names the roles and no free content.
func TestARoleChangeIsTraceableAndAtomic(t *testing.T) {
	j := newJournal(t)
	change := func(commit bool) error {
		tx, err := j.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		app, _ := pgstore.NewAppender(tx)
		lg, _ := audit.NewLogger(app, audit.LoggerOptions{})
		req := access.Request{
			Actor: mustUser(t, aliceID), Action: access.ActionMembershipChangeRole,
			Tenant:  access.Tenant{ID: mustTenant(t, tenantAID), Kind: access.KindGroup},
			Target:  &access.Target{TenantID: mustTenant(t, tenantAID), UserID: mustUser(t, carolID), Role: access.RoleAdmin},
			NewRole: access.RoleMember,
		}
		entry := audit.EntryFromDecision(mustCorr(t, corrHex), req, access.Decision{Allowed: true, Reason: access.ReasonAllowed}, audit.Resource{})
		if _, err := lg.Record(ctx, entry); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE memberships SET role = 'member' WHERE tenant_id = $1 AND user_id = $2`, tenantAID, carolID); err != nil {
			return err
		}
		if !commit {
			return nil
		}
		return tx.Commit()
	}
	roleOfCarol := func() string {
		var r string
		_ = j.db.QueryRow(`SELECT role FROM memberships WHERE tenant_id = $1 AND user_id = $2`, tenantAID, carolID).Scan(&r)
		return r
	}

	if err := change(false); err != nil {
		t.Fatal(err)
	}
	if got, _ := j.list(aliceID, tenantAID); roleOfCarol() != "admin" || hasOperation(got, access.ActionMembershipChangeRole) {
		t.Fatal("an abandoned change left a role or an event")
	}

	if err := change(true); err != nil {
		t.Fatal(err)
	}
	got, err := j.list(aliceID, tenantAID)
	if err != nil {
		t.Fatal(err)
	}
	var found *audit.Event
	for i, e := range got.Events {
		if e.Operation == audit.Operation(access.ActionMembershipChangeRole) {
			found = &got.Events[i]
		}
	}
	if roleOfCarol() != "member" || found == nil {
		t.Fatalf("role %q, event %v", roleOfCarol(), found)
	}
	if found.Actor.String() != aliceID || found.Tenant.String() != tenantAID || found.Outcome != audit.OutcomeAllow ||
		found.Resource.Type != audit.ResourceMembership || found.Resource.ID != carolID ||
		found.PreviousRole != access.RoleAdmin || found.NewRole != access.RoleMember {
		t.Fatalf("the change is not fully traced: %+v", found)
	}

	// A refused change by an admin is traced too, with its closed reason.
	denied := audit.EntryFromDecision(mustCorr(t, corrHex), access.Request{
		Actor: mustUser(t, carolID), Action: access.ActionMembershipChangeRole,
		Tenant:  access.Tenant{ID: mustTenant(t, tenantAID), Kind: access.KindGroup},
		Target:  &access.Target{TenantID: mustTenant(t, tenantAID), UserID: mustUser(t, aliceID), Role: access.RoleOwner},
		NewRole: access.RoleMember,
	}, access.Decision{Reason: access.ReasonRoleChangeDenied}, audit.Resource{})
	if _, err := j.logger.Record(ctx, denied); err != nil {
		t.Fatal(err)
	}
	got, _ = j.list(aliceID, tenantAID)
	var refused bool
	for _, e := range got.Events {
		refused = refused || (e.Outcome == audit.OutcomeDeny && e.Reason == access.ReasonRoleChangeDenied && e.PreviousRole == access.RoleOwner)
	}
	if !refused {
		t.Fatal("the refused role change is not traced")
	}
}

func hasOperation(p audit.Page, a access.Action) bool {
	for _, e := range p.Events {
		if e.Operation == audit.Operation(a) {
			return true
		}
	}
	return false
}

// Nothing a caller could put in the journal survives as free content: stored
// rows are made of identifiers and closed codes, which the stored text proves.
func TestStoredRowsHoldOnlyIdentifiersAndCodes(t *testing.T) {
	j := newJournal(t)
	for _, bad := range []func(*audit.Entry){
		func(e *audit.Entry) { e.Reason = "prompt=write me a poem" },
		func(e *audit.Entry) { e.Operation = "eyJhbGciOiJIUzI1NiJ9.token" },
		func(e *audit.Entry) { e.Resource.ID = "my-secret-key" },
	} {
		e := event(t, tenantAID, aliceID, j.now).Entry
		bad(&e)
		if _, err := j.logger.Record(ctx, e); err == nil {
			t.Fatal("a free text entry was recorded")
		}
	}
	if _, err := j.list(aliceID, tenantAID); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := j.db.QueryRow(`SELECT count(*) FROM audit_events e WHERE to_jsonb(e)::text ~* '(prompt|token|secret|eyJ|poem)'`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("%d rows hold free content (%v)", rows, err)
	}
	if err := j.db.QueryRow(`SELECT count(*) FROM audit_events e WHERE to_jsonb(e)::text ~ '@'`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("%d rows hold an address (%v)", rows, err)
	}
}

// Events past the retention are invisible to the reader at once, still stored,
// and removed by the platform purge.
func TestRetentionHidesThenPurges(t *testing.T) {
	j := newJournal(t)
	old := event(t, tenantAID, bobID, j.now.Add(-400*24*time.Hour)) // default period: 365 days
	recent := event(t, tenantAID, bobID, j.now.Add(-24*time.Hour))
	for _, e := range []audit.Event{old, recent} {
		if err := j.store.Append(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	has := func(p audit.Page, id string) bool {
		for _, e := range p.Events {
			if e.ID == id {
				return true
			}
		}
		return false
	}

	page, err := j.list(aliceID, tenantAID)
	if err != nil || has(page, old.ID) || !has(page, recent.ID) {
		t.Fatalf("%v: old visible %v, recent visible %v", err, has(page, old.ID), has(page, recent.ID))
	}
	if n := count(t, j.db, "audit_events"); n < 2 {
		t.Fatalf("the old event is already gone: %d rows", n)
	}

	n, err := audit.Purge(ctx, j.store, audit.Retention{}, j.now)
	if err != nil || n != 1 {
		t.Fatalf("purged %d, %v", n, err)
	}
	if got, _ := j.store.Query(ctx, audit.Query{Tenant: old.Tenant, Limit: 100}); has(got, old.ID) || !has(got, recent.ID) {
		t.Fatal("the purge did not keep exactly the retained events")
	}
}
