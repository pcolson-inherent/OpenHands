package pgstore_test

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/pgstore"
)

func TestDeleteBeforeIsStrictAndPlatformWide(t *testing.T) {
	s := newStore(t)
	for i, ten := range []string{tenantAID, tenantBID, tenantAID, tenantBID} {
		_ = s.Append(ctx, event(t, ten, aliceID, base.Add(time.Duration(i)*time.Hour)))
	}

	n, err := s.DeleteBefore(ctx, base.Add(2*time.Hour))

	if err != nil || n != 2 {
		t.Fatalf("deleted %d, %v; want 2 (one per tenant, the cutoff itself kept)", n, err)
	}
	for _, ten := range []string{tenantAID, tenantBID} {
		p, _ := s.Query(ctx, audit.Query{Tenant: mustTenant(t, ten), Limit: 10})
		if len(p.Events) != 1 {
			t.Errorf("tenant %s keeps %d events, want 1", ten, len(p.Events))
		}
	}
	if n, err := s.DeleteBefore(ctx, base.Add(2*time.Hour)); err != nil || n != 0 {
		t.Fatalf("second purge: %d, %v", n, err)
	}
	if n, err := s.DeleteBefore(ctx, time.Time{}); err != nil || n != 0 {
		t.Fatalf("the zero cutoff deleted %d, %v", n, err)
	}
}

func TestDeleteBeforeFollowsTheRetentionOfTheAuditPackage(t *testing.T) {
	s := newStore(t)
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	ret, err := audit.NewRetention(30 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	old := event(t, tenantAID, aliceID, now.Add(-31*24*time.Hour))
	edge := event(t, tenantAID, aliceID, now.Add(-30*24*time.Hour))
	fresh := event(t, tenantAID, aliceID, now.Add(-time.Hour))
	for _, e := range []audit.Event{old, edge, fresh} {
		_ = s.Append(ctx, e)
	}

	n, err := audit.Purge(ctx, s, ret, now)

	if err != nil || n != 1 {
		t.Fatalf("purged %d, %v; want only the event past the period", n, err)
	}
	p, _ := s.Query(ctx, audit.Query{Tenant: old.Tenant, Limit: 10})
	if len(p.Events) != 2 {
		t.Fatalf("%d events left, want 2", len(p.Events))
	}
}

func TestPurgeRunsAlongsideAppendsAndReads(t *testing.T) {
	s := newStore(t)
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				if err := s.Append(ctx, event(t, tenantAID, aliceID, base.Add(time.Duration(i)*time.Second))); err != nil {
					t.Error(err)
				}
				if _, err := s.DeleteBefore(ctx, base.Add(10*time.Second)); err != nil {
					t.Error(err)
				}
				if _, err := s.Query(ctx, audit.Query{Tenant: mustTenant(t, tenantAID), Limit: 10}); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
}

// The journal is append only: no statement changes or removes an event except
// the platform purge, even with the privileges of the table owner.
func TestJournalIsAppendOnly(t *testing.T) {
	s, db := newStoreDB(t)
	e := event(t, tenantAID, aliceID, base)
	if err := s.Append(ctx, e); err != nil {
		t.Fatal(err)
	}
	for name, stmt := range map[string]string{
		"update the outcome":       `UPDATE audit_events SET outcome = 'allow', reason = 'allowed'`,
		"update the tenant":        `UPDATE audit_events SET tenant_id = '` + tenantBID + `'`,
		"update the time":          `UPDATE audit_events SET occurred_at = now()`,
		"delete":                   `DELETE FROM audit_events`,
		"delete one":               `DELETE FROM audit_events WHERE id = '` + e.ID + `'`,
		"truncate":                 `TRUNCATE audit_events`,
		"upsert over the event":    `INSERT INTO audit_events SELECT * FROM audit_events ON CONFLICT (id) DO UPDATE SET reason = 'other', outcome = 'deny'`,
		"a flag set by the caller": `BEGIN; SET LOCAL audit.purge = 'on'; UPDATE audit_events SET reason = 'other'; COMMIT`,
	} {
		if _, err := db.Exec(stmt); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	p, err := s.Query(ctx, audit.Query{Tenant: e.Tenant, Limit: 10})
	if err != nil || len(p.Events) != 1 || p.Events[0].ID != e.ID || p.Events[0].Outcome != audit.OutcomeDeny {
		t.Fatalf("the event changed: %v, %+v", err, p)
	}
}

func rolePool(t *testing.T, database, role string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn(role, "pw-"+role, database))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(4)
	return db
}

// Who may delete is a matter of privileges: the role of the gateway writes and
// reads, only the platform role can run the purge, and the purge function is
// the only door.
func TestOnlyThePlatformRoleCanPurge(t *testing.T) {
	name, admin := newDatabase(t, 4)
	mustExec(t, admin, readMigration(t, "0027_audit.up.sql"))
	mustExec(t, admin, readMigration(t, "0046_audit_denial_aggregation.up.sql"))

	suffix := strings.ReplaceAll(name, "auditstore_", "")
	app, platform := "audit_app_"+suffix, "audit_platform_"+suffix
	for _, r := range []string{app, platform} {
		mustExec(t, admin, fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD 'pw-%s'`, r, r))
		t.Cleanup(func() {
			a, err := sql.Open("pgx", dsn("postgres", pgPassword, "postgres"))
			if err == nil {
				_, _ = a.Exec(fmt.Sprintf(`DROP ROLE IF EXISTS %s`, r))
				a.Close()
			}
		})
	}
	mustExec(t, admin, fmt.Sprintf(`GRANT INSERT, SELECT ON audit_events TO %s`, app))
	mustExec(t, admin, fmt.Sprintf(`GRANT SELECT, INSERT, UPDATE ON audit_denial_windows TO %s`, app))
	mustExec(t, admin, fmt.Sprintf(`GRANT EXECUTE ON FUNCTION audit_purge_before(timestamptz) TO %s`, platform))

	appStore, _ := pgstore.New(rolePool(t, name, app))
	platformStore, _ := pgstore.New(rolePool(t, name, platform))
	old := event(t, tenantAID, aliceID, base)
	if err := appStore.Append(ctx, old); err != nil {
		t.Fatalf("the application role cannot append: %v", err)
	}
	if p, err := appStore.Query(ctx, audit.Query{Tenant: old.Tenant, Limit: 1}); err != nil || len(p.Events) != 1 {
		t.Fatalf("the application role cannot read: %v, %+v", err, p)
	}

	appDB := rolePool(t, name, app)
	for name, stmt := range map[string]string{
		"delete":              `DELETE FROM audit_events`,
		"update":              `UPDATE audit_events SET reason = 'other'`,
		"truncate":            `TRUNCATE audit_events`,
		"purge function":      `SELECT audit_purge_before(now())`,
		"delete with flag":    `BEGIN; SET LOCAL audit.purge = 'on'; DELETE FROM audit_events; COMMIT`,
		"disable the trigger": `ALTER TABLE audit_events DISABLE TRIGGER ALL`,
		"drop the table":      `DROP TABLE audit_events`,
	} {
		if _, err := appDB.Exec(stmt); err == nil {
			t.Errorf("the application role could %s", name)
		}
	}
	if _, err := appStore.DeleteBefore(ctx, base.Add(time.Hour)); err == nil {
		t.Fatal("the application role purged through the store")
	}
	if p, _ := appStore.Query(ctx, audit.Query{Tenant: old.Tenant, Limit: 1}); len(p.Events) != 1 {
		t.Fatal("the event is gone")
	}

	if n, err := platformStore.DeleteBefore(ctx, base.Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("the platform role purged %d, %v; want 1", n, err)
	}
	platformDB := rolePool(t, name, platform)
	if _, err := platformDB.Exec(`DELETE FROM audit_events`); err == nil {
		t.Error("the platform role deletes outside the purge function")
	}
	if _, err := platformDB.Exec(`INSERT INTO audit_events (id, occurred_at, tenant_id, actor_id, correlation_id, operation, outcome, reason, resource_type)
		VALUES (gen_random_uuid(), now(), $1, $2, $3, 'session.read', 'deny', 'session_private', 'session')`, tenantAID, aliceID, corrHex); err == nil {
		t.Error("the platform role writes events")
	}
}

// A purge reports the count it removed and leaves the table's other rows,
// including events of a tenant that no longer exists and of deleted accounts.
func TestEventsOutliveTheirTenantAndAccountsUntilRetention(t *testing.T) {
	db := openIdentityDB(t, 4)
	s, _ := pgstore.New(db)
	seedAccount(t, db, aliceID)
	seedGroup(t, db, tenantAID, aliceID)
	e := event(t, tenantAID, aliceID, base)
	if err := s.Append(ctx, e); err != nil {
		t.Fatal(err)
	}

	mustExec(t, db, `DELETE FROM tenants WHERE id = $1`, tenantAID)
	mustExec(t, db, `DELETE FROM users WHERE id = $1`, aliceID)

	p, err := s.Query(ctx, audit.Query{Tenant: e.Tenant, Limit: 10})
	if err != nil || len(p.Events) != 1 {
		t.Fatalf("the trace of a deleted tenant is gone: %v, %+v", err, p)
	}
	if n, err := s.DeleteBefore(ctx, base.Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("%d, %v", n, err)
	}
}

func TestAPurgeFailsClosedOnDatabaseErrors(t *testing.T) {
	s, db := newStoreDB(t)
	_ = s.Append(ctx, event(t, tenantAID, aliceID, base))
	mustExec(t, db, `DROP FUNCTION audit_purge_before(timestamptz)`)
	if n, err := s.DeleteBefore(ctx, base.Add(time.Hour)); err == nil || errors.Is(err, audit.ErrInvalidQuery) || n != 0 {
		t.Fatalf("%d, %v", n, err)
	}
}
