package pgstore_test

import (
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/pgstore"
)

// The refusals of the journal are bounded: the first refusal of an account for
// an operation and a reason in a tenant, in a window, is an event; the others
// raise a counter (migration 0046).

const win = 10 * time.Minute

type denialEnv struct {
	db      *sql.DB
	store   *pgstore.Store
	metrics *audit.Counters
	app     *pgstore.DenialAppender
}

func newDenialEnv(t testing.TB) denialEnv {
	t.Helper()
	db := openDB(t, 40)
	store, err := pgstore.New(db)
	if err != nil {
		t.Fatal(err)
	}
	m := &audit.Counters{}
	app, err := pgstore.NewDenialAppender(db, pgstore.DenialOptions{Window: win, Metrics: m})
	if err != nil {
		t.Fatal(err)
	}
	return denialEnv{db: db, store: store, metrics: m, app: app}
}

// deny builds a denied session read of actor in ten at time at.
func deny(t testing.TB, ten, actor string, at time.Time) audit.Event {
	t.Helper()
	return event(t, ten, actor, at)
}

func (d denialEnv) rows(t testing.TB, table string) int { return count(t, d.db, table) }

func (d denialEnv) page(t testing.TB, ten string, q audit.Query) []audit.Event {
	t.Helper()
	q.Tenant = mustTenant(t, ten)
	if q.Limit == 0 {
		q.Limit = 500
	}
	p, err := d.store.Query(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	return p.Events
}

func TestABurstOfRefusalsIsOneEventAndAnExactCount(t *testing.T) {
	d := newDenialEnv(t)
	// Three "replicas": separate pools on the same database. Nothing is shared
	// between them but PostgreSQL.
	var replicas []*pgstore.DenialAppender
	for i := 0; i < 3; i++ {
		pool, err := sql.Open("pgx", dsn("postgres", pgPassword, dbName(t, d.db)))
		if err != nil {
			t.Fatal(err)
		}
		pool.SetMaxOpenConns(10)
		t.Cleanup(func() { pool.Close() })
		a, err := pgstore.NewDenialAppender(pool, pgstore.DenialOptions{Window: win, Metrics: d.metrics})
		if err != nil {
			t.Fatal(err)
		}
		replicas = append(replicas, a)
	}

	const n = 300
	start := base.Add(time.Hour + 17*time.Second) // inside one window
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e := deny(t, tenantAID, aliceID, start.Add(time.Duration(i)*time.Millisecond))
			errs <- replicas[i%len(replicas)].Append(ctx, e)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("a refusal was not accounted for: %v", err)
		}
	}

	if got := d.rows(t, "audit_events"); got != 1 {
		t.Fatalf("a burst of %d identical refusals wrote %d events, want 1", n, got)
	}
	events := d.page(t, tenantAID, audit.Query{})
	if len(events) != 1 {
		t.Fatalf("events = %d", len(events))
	}
	// The count is verifiable from the journal itself: 1 + repeats.
	if got := 1 + events[0].Repeats; got != n {
		t.Fatalf("1 + repeats = %d, want %d", got, n)
	}
	if events[0].LastRepeat.Before(events[0].Time) || events[0].LastRepeat.After(start.Add(n*time.Millisecond)) {
		t.Fatalf("last repeat %v outside [%v, %v]", events[0].LastRepeat, events[0].Time, start.Add(n*time.Millisecond))
	}
	snap := d.metrics.Snapshot()
	if snap.DenialsRecorded != 1 || snap.DenialsAggregated != n-1 || snap.WriteFailuresDeny != 0 || snap.WriteFailuresAllow != 0 {
		t.Fatalf("metrics = %+v, want 1 recorded and %d aggregated", snap, n-1)
	}
}

func dbName(t testing.TB, db *sql.DB) string {
	t.Helper()
	var name string
	if err := db.QueryRow(`SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name
}

// The key holds the tenant and the account, then what was attempted: one
// account's traffic never hides the first refusal of anyone else, of the same
// account elsewhere or of another operation or reason.
func TestOneAccountsRefusalsNeverHideAnotherTrace(t *testing.T) {
	d := newDenialEnv(t)
	at := base.Add(time.Hour)
	for i := 0; i < 50; i++ {
		if err := d.app.Append(ctx, deny(t, tenantAID, aliceID, at.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}

	other := []struct {
		name string
		e    audit.Event
	}{
		{"another account, same tenant", deny(t, tenantAID, bobID, at.Add(time.Minute))},
		{"same account, another tenant", deny(t, tenantBID, aliceID, at.Add(time.Minute))},
	}
	op := deny(t, tenantAID, aliceID, at.Add(time.Minute))
	op.Operation = audit.Operation(access.ActionSessionSendMessage)
	other = append(other, struct {
		name string
		e    audit.Event
	}{"another operation", op})
	rs := deny(t, tenantAID, aliceID, at.Add(time.Minute))
	rs.Reason = access.ReasonCreatorOnly
	other = append(other, struct {
		name string
		e    audit.Event
	}{"another reason", rs})

	for _, o := range other {
		if err := d.app.Append(ctx, o.e); err != nil {
			t.Fatalf("%s: %v", o.name, err)
		}
	}
	if got := d.rows(t, "audit_events"); got != 5 {
		t.Fatalf("events = %d, want the flood's first and one for each of the 4 others", got)
	}
	for _, o := range other {
		found := false
		for _, e := range d.page(t, string(o.e.Tenant.String()), audit.Query{}) {
			found = found || e.ID == o.e.ID
		}
		if !found {
			t.Errorf("%s: its first refusal is not in the journal", o.name)
		}
	}
	if snap := d.metrics.Snapshot(); snap.DenialsRecorded != 5 || snap.DenialsAggregated != 49 {
		t.Fatalf("metrics = %+v", snap)
	}
}

func TestANewWindowWritesANewFirstRefusal(t *testing.T) {
	d := newDenialEnv(t)
	t0 := base.Add(time.Hour) // a multiple of the window since the epoch
	for _, at := range []time.Time{
		t0, t0.Add(win - time.Microsecond), // one window
		t0.Add(win), t0.Add(2*win - time.Microsecond), // the next
		t0.Add(5 * win), // a later one
	} {
		if err := d.app.Append(ctx, deny(t, tenantAID, aliceID, at)); err != nil {
			t.Fatal(err)
		}
	}
	events := d.page(t, tenantAID, audit.Query{})
	if len(events) != 3 {
		t.Fatalf("events = %d, want 3 windows", len(events))
	}
	// Newest first: 1, 1 repeat, 1 repeat.
	if events[0].Repeats != 0 || events[1].Repeats != 1 || events[2].Repeats != 1 {
		t.Fatalf("repeats = %d, %d, %d", events[0].Repeats, events[1].Repeats, events[2].Repeats)
	}
}

// An allowed event is a row of its own, in the caller's transaction, and never
// touches a counter.
func TestAllowedEventsKeepAnIndividualTransactionalTrace(t *testing.T) {
	d := newDenialEnv(t)
	allow := func(at time.Time) audit.Event {
		e := deny(t, tenantAID, aliceID, at)
		e.Outcome, e.Reason = audit.OutcomeAllow, access.ReasonAllowed
		return e
	}
	for i := 0; i < 20; i++ {
		if err := d.app.Append(ctx, allow(base.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	if d.rows(t, "audit_events") != 20 || d.rows(t, "audit_denial_windows") != 0 {
		t.Fatalf("events=%d counters=%d, want 20 and 0", d.rows(t, "audit_events"), d.rows(t, "audit_denial_windows"))
	}

	// In a transaction the event follows the caller: rolled back, it is gone.
	tx, err := d.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	a, err := pgstore.NewDenialAppender(tx, pgstore.DenialOptions{Window: win})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Append(ctx, allow(base.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if err := a.Append(ctx, deny(t, tenantAID, bobID, base.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if d.rows(t, "audit_events") != 20 || d.rows(t, "audit_denial_windows") != 0 {
		t.Fatal("a rolled back transaction left an event or a counter")
	}
	// The refusal of the rolled back transaction left no counter behind that
	// would swallow the next one.
	if err := d.app.Append(ctx, deny(t, tenantAID, bobID, base.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if d.rows(t, "audit_events") != 21 {
		t.Fatal("the first refusal after a rollback was not written")
	}
}

// A counter never exists without the event it counts: when the event cannot be
// written the counter is not either, so the next refusal is a first one.
func TestACounterNeverOutlivesAFailedFirstEvent(t *testing.T) {
	d := newDenialEnv(t)
	mustExec(t, d.db, `CREATE FUNCTION refuse_event() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'SECRET-DRIVER-TEXT'; END $$`)
	mustExec(t, d.db, `CREATE TRIGGER refuse_event BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION refuse_event()`)

	err := d.app.Append(ctx, deny(t, tenantAID, aliceID, base))
	if err == nil || errors.Is(err, audit.ErrInvalidEntry) || errors.Is(err, audit.ErrDuplicate) {
		t.Fatalf("a storage failure must be reported as such, got %v", err)
	}
	if d.rows(t, "audit_denial_windows") != 0 || d.rows(t, "audit_events") != 0 {
		t.Fatal("a failed write left a counter or an event")
	}
	if snap := d.metrics.Snapshot(); snap.DenialsRecorded != 0 || snap.DenialsAggregated != 0 {
		t.Fatalf("a failed write was counted as a refusal: %+v", snap)
	}

	mustExec(t, d.db, `DROP TRIGGER refuse_event ON audit_events`)
	if err := d.app.Append(ctx, deny(t, tenantAID, aliceID, base)); err != nil {
		t.Fatal(err)
	}
	if d.rows(t, "audit_events") != 1 {
		t.Fatal("the refusal after the outage was swallowed by a counter")
	}
}

// Failed writes are told apart from refusals folded into a counter.
func TestFailedWritesAreNotAggregatedRefusals(t *testing.T) {
	d := newDenialEnv(t)
	m := &audit.Counters{}
	logger, err := audit.NewLogger(d.app, audit.LoggerOptions{Metrics: m, Clock: func() time.Time { return base.Add(time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	entry := deny(t, tenantAID, aliceID, base).Entry

	for i := 0; i < 3; i++ {
		if _, err := logger.Record(ctx, entry); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(t, d.db, `ALTER TABLE audit_denial_windows RENAME TO audit_denial_windows_gone`)
	for i := 0; i < 2; i++ {
		if _, err := logger.Record(ctx, entry); !errors.Is(err, audit.ErrUnavailable) {
			t.Fatalf("an unavailable journal must fail closed, got %v", err)
		}
	}
	allow := entry
	allow.Outcome, allow.Reason = audit.OutcomeAllow, access.ReasonAllowed
	mustExec(t, d.db, `ALTER TABLE audit_events RENAME TO audit_events_gone`)
	if _, err := logger.Record(ctx, allow); !errors.Is(err, audit.ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
	// An entry that does not fit its type is not a failed write.
	bad := entry
	bad.Reason = "Bearer abc"
	if _, err := logger.Record(ctx, bad); !errors.Is(err, audit.ErrInvalidEntry) {
		t.Fatalf("got %v", err)
	}

	// The aggregator reports to d.metrics, the logger's failures to m: both
	// views are separate counters.
	if s := d.metrics.Snapshot(); s.DenialsRecorded != 1 || s.DenialsAggregated != 2 || s.WriteFailuresDeny != 0 {
		t.Fatalf("store metrics = %+v", s)
	}
	if s := m.Snapshot(); s.WriteFailuresDeny != 2 || s.WriteFailuresAllow != 1 || s.DenialsRecorded != 0 || s.DenialsAggregated != 0 {
		t.Fatalf("logger metrics = %+v, want 2 failed refusals and 1 failed allow, nothing aggregated", s)
	}
}

func TestADuplicateEventIDIsReportedAndNotCounted(t *testing.T) {
	d := newDenialEnv(t)
	e := deny(t, tenantAID, aliceID, base.Add(time.Hour))
	if err := d.app.Append(ctx, e); err != nil {
		t.Fatal(err)
	}
	again := e
	again.Time = e.Time.Add(time.Second)
	if err := d.app.Append(ctx, again); !errors.Is(err, audit.ErrDuplicate) {
		t.Fatalf("got %v, want ErrDuplicate", err)
	}
	var occ int
	mustScan(t, d.db, `SELECT occurrences FROM audit_denial_windows`, &occ)
	if occ != 1 {
		t.Fatalf("occurrences = %d: a replayed id was counted as a repeat", occ)
	}
}

func mustScan(t testing.TB, db *sql.DB, q string, dst ...any) {
	t.Helper()
	if err := db.QueryRow(q).Scan(dst...); err != nil {
		t.Fatal(err)
	}
}

func TestADenialThatDoesNotFitItsTypeTouchesNothing(t *testing.T) {
	d := newDenialEnv(t)
	bad := deny(t, tenantAID, aliceID, base)
	bad.Reason = "Bearer abc.def"
	if err := d.app.Append(ctx, bad); !errors.Is(err, audit.ErrInvalidEntry) {
		t.Fatalf("got %v", err)
	}
	if d.rows(t, "audit_events") != 0 || d.rows(t, "audit_denial_windows") != 0 {
		t.Fatal("an invalid entry wrote something")
	}
}

// The counters hold typed values and nothing a prompt or a token could ride on,
// whoever writes them.
func TestCountersHaveNowhereToHoldFreeText(t *testing.T) {
	d := newDenialEnv(t)
	rows, err := d.db.Query(`SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'audit_denial_windows'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	free := map[string]bool{}
	for rows.Next() {
		var name, typ string
		if err := rows.Scan(&name, &typ); err != nil {
			t.Fatal(err)
		}
		switch typ {
		case "uuid", "bigint", "timestamp with time zone":
		case "text":
			free[name] = true
		default:
			t.Errorf("column %s has type %s", name, typ)
		}
	}
	if len(free) != 2 || !free["operation"] || !free["reason"] {
		t.Fatalf("text columns = %v, want operation and reason only", free)
	}
	insert := `INSERT INTO audit_denial_windows (tenant_id, actor_id, operation, reason, window_start, first_event_id, first_seen_at, last_seen_at, occurrences)
		VALUES ($1, $2, $3, $4, $5, gen_random_uuid(), $5, $5, 1)`
	for name, args := range map[string][]any{
		"a token as the reason":   {tenantAID, aliceID, "session.read", "Bearer eyJhbGciOi", base},
		"a sentence as operation": {tenantAID, aliceID, "please summarize the prompt", "session_private", base},
		"a very long reason":      {tenantAID, aliceID, "session.read", strings.Repeat("a", 200), base},
		"the nil tenant":          {"00000000-0000-0000-0000-000000000000", aliceID, "session.read", "session_private", base},
	} {
		if _, err := d.db.Exec(insert, args...); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := d.db.Exec(`INSERT INTO audit_denial_windows (tenant_id, actor_id, operation, reason, window_start, first_event_id, first_seen_at, last_seen_at, occurrences)
		VALUES ($1, $2, 'session.read', 'x', $3, gen_random_uuid(), $3, $3, 0)`, tenantAID, aliceID, base); err == nil {
		t.Error("a counter of zero was accepted")
	}
}

// The counters only count up; only the retention purge removes them.
func TestCountersOnlyGrowAndAreNotDeletableOutsideThePurge(t *testing.T) {
	d := newDenialEnv(t)
	for i := 0; i < 3; i++ {
		if err := d.app.Append(ctx, deny(t, tenantAID, aliceID, base.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	for name, stmt := range map[string]string{
		"lower the count":                      `UPDATE audit_denial_windows SET occurrences = 1`,
		"reset the count":                      `UPDATE audit_denial_windows SET occurrences = 0`,
		"move to another tenant":               `UPDATE audit_denial_windows SET tenant_id = '` + tenantBID + `'`,
		"move to another actor":                `UPDATE audit_denial_windows SET actor_id = '` + bobID + `'`,
		"rewrite the reason":                   `UPDATE audit_denial_windows SET reason = 'other'`,
		"point at another event":               `UPDATE audit_denial_windows SET first_event_id = gen_random_uuid()`,
		"move the first sighting":              `UPDATE audit_denial_windows SET first_seen_at = first_seen_at + interval '1 second'`,
		"move last seen back":                  `UPDATE audit_denial_windows SET last_seen_at = last_seen_at - interval '1 hour'`,
		"delete":                               `DELETE FROM audit_denial_windows`,
		"truncate":                             `TRUNCATE audit_denial_windows`,
		"a flag set by the caller on a update": `BEGIN; SET LOCAL audit.purge = 'on'; UPDATE audit_denial_windows SET occurrences = 1; COMMIT`,
	} {
		if _, err := d.db.Exec(stmt); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	var occ int
	mustScan(t, d.db, `SELECT occurrences FROM audit_denial_windows`, &occ)
	if occ != 3 {
		t.Fatalf("occurrences = %d, want 3", occ)
	}
	// Counting up is what it is for.
	mustExec(t, d.db, `UPDATE audit_denial_windows SET occurrences = occurrences + 1, last_seen_at = last_seen_at + interval '1 second'`)
}

// The journal stays immutable: counting never rewrites the first event.
func TestTheFirstEventIsNeverRewrittenByItsCounter(t *testing.T) {
	d := newDenialEnv(t)
	first := deny(t, tenantAID, aliceID, base.Add(time.Hour))
	if err := d.app.Append(ctx, first); err != nil {
		t.Fatal(err)
	}
	var before string
	mustScan(t, d.db, `SELECT row(e.*)::text FROM audit_events e`, &before)
	for i := 1; i <= 10; i++ {
		if err := d.app.Append(ctx, deny(t, tenantAID, aliceID, base.Add(time.Hour+time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	var after string
	mustScan(t, d.db, `SELECT row(e.*)::text FROM audit_events e`, &after)
	if before != after {
		t.Fatalf("the first event changed:\n%s\n%s", before, after)
	}
	// And it is still protected by its own guard.
	if _, err := d.db.Exec(`UPDATE audit_events SET reason = 'other'`); err == nil {
		t.Fatal("the journal accepted an update")
	}
}

// A counter cannot be attached to an event of another tenant.
func TestACounterOnlyJoinsTheEventOfItsOwnTenant(t *testing.T) {
	d := newDenialEnv(t)
	e := deny(t, tenantAID, aliceID, base.Add(time.Hour))
	if err := d.app.Append(ctx, e); err != nil {
		t.Fatal(err)
	}
	mustExec(t, d.db, `ALTER TABLE audit_denial_windows DISABLE TRIGGER ALL`)
	mustExec(t, d.db, `UPDATE audit_denial_windows SET tenant_id = $1, occurrences = 99`, tenantBID)
	if got := d.page(t, tenantAID, audit.Query{}); len(got) != 1 || got[0].Repeats != 0 {
		t.Fatalf("a counter of tenant B decorates an event of tenant A: %+v", got)
	}
}

func TestDenialWindowOptionIsBounded(t *testing.T) {
	db := openDB(t, 2)
	for _, w := range []time.Duration{-time.Second, time.Second, 25 * time.Hour} {
		if _, err := pgstore.NewDenialAppender(db, pgstore.DenialOptions{Window: w}); err == nil {
			t.Errorf("window %s accepted", w)
		}
	}
	if a, err := pgstore.NewDenialAppender(db, pgstore.DenialOptions{}); err != nil || a.Window() != pgstore.DefaultDenialWindow {
		t.Fatalf("default window: %v, %v", a, err)
	}
	if _, err := pgstore.NewDenialAppender(nil, pgstore.DenialOptions{}); err == nil {
		t.Fatal("nil executor accepted")
	}
}

func TestStoreQueryFilterEventsStillWorkWithCounters(t *testing.T) {
	d := newDenialEnv(t)
	for i := 0; i < 4; i++ {
		if err := d.app.Append(ctx, deny(t, tenantAID, aliceID, base.Add(time.Hour+time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	e := deny(t, tenantAID, bobID, base.Add(2*time.Hour))
	e.Outcome, e.Reason = audit.OutcomeAllow, access.ReasonAllowed
	if err := d.app.Append(ctx, e); err != nil {
		t.Fatal(err)
	}
	got := d.page(t, tenantAID, audit.Query{Outcome: audit.OutcomeDeny, Actor: mustUser(t, aliceID), Operation: audit.Operation(access.ActionSessionRead)})
	if len(got) != 1 || got[0].Repeats != 3 {
		t.Fatalf("got %+v", got)
	}
	if all := d.page(t, tenantAID, audit.Query{Limit: 1}); len(all) != 1 || all[0].Repeats != 0 {
		t.Fatalf("an allowed event carries a count: %+v", all)
	}
}

// An event inserted concurrently can be invisible to the initial duplicate
// check but still conflict when the journal insert reaches its unique index.
func TestConcurrentDuplicateDoesNotLeaveADenialWindow(t *testing.T) {
	d := newDenialEnv(t)
	e := deny(t, tenantAID, aliceID, base)
	tx, err := d.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	first, err := pgstore.NewAppender(tx)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Append(ctx, e); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- d.app.Append(ctx, e) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var blocked bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second writer never waited on the event ID")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, audit.ErrDuplicate) {
		t.Fatalf("expected duplicate, got %v", err)
	}
	if d.rows(t, "audit_denial_windows") != 0 {
		t.Fatal("duplicate append committed a counter for another writer's event")
	}
}
