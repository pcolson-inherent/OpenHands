package pgstore_test

import (
	"database/sql"
	"reflect"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/audit/pgstore"
)

const (
	denialUp   = "0046_audit_denial_aggregation.up.sql"
	denialDown = "0046_audit_denial_aggregation.down.sql"
)

func TestDenialMigrationIsReversibleAndIdempotentToRollBack(t *testing.T) {
	db := emptyDB(t, 4)
	mustExec(t, db, readMigration(t, "0027_audit.up.sql"))
	journal := catalog(t, db)

	mustExec(t, db, readMigration(t, denialUp))
	with := catalog(t, db)
	if reflect.DeepEqual(journal, with) {
		t.Fatal("the migration created nothing")
	}

	// With rows: the events must outlive the rollback of the counters.
	app, err := pgstore.NewDenialAppender(db, pgstore.DenialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := app.Append(ctx, event(t, tenantAID, aliceID, time.Now().Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(t, db, readMigration(t, denialDown))
	if got := catalog(t, db); !reflect.DeepEqual(journal, got) {
		t.Fatalf("the rollback left a trace.\nbefore: %v\nafter:  %v", journal, got)
	}
	if n := count(t, db, "audit_events"); n != 1 {
		t.Fatalf("the rollback touched the journal: %d events", n)
	}
	mustExec(t, db, readMigration(t, denialDown)) // nothing left: no error

	mustExec(t, db, readMigration(t, denialUp))
	if got := catalog(t, db); !reflect.DeepEqual(with, got) {
		t.Fatalf("the reapplied schema differs.\nfirst: %v\nagain: %v", with, got)
	}
	// The purge still works with and without the counters.
	mustExec(t, db, readMigration(t, denialDown))
	mustExec(t, db, `SELECT audit_purge_before(now() + interval '1 day')`)
	if n := count(t, db, "audit_events"); n != 0 {
		t.Fatalf("the purge left %d events after the counters were removed", n)
	}
}

func TestDenialMigrationRequiresTheJournalAndIsAtomic(t *testing.T) {
	db := emptyDB(t, 2)
	before := catalog(t, db)
	if _, err := db.Exec(readMigration(t, denialUp)); err == nil {
		t.Fatal("the migration applied without 0027")
	}
	if got := catalog(t, db); !reflect.DeepEqual(before, got) {
		t.Fatalf("a refused migration left objects: %v", got)
	}

	// A name clash half way leaves nothing behind either.
	mustExec(t, db, readMigration(t, "0027_audit.up.sql"))
	mustExec(t, db, `CREATE FUNCTION audit_denial_windows_purge() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END'`)
	before = catalog(t, db)
	if _, err := db.Exec(readMigration(t, denialUp)); err == nil {
		t.Fatal("the migration applied over a clashing object")
	}
	if got := catalog(t, db); !reflect.DeepEqual(before, got) {
		t.Fatalf("a failed migration left objects.\nbefore: %v\nafter:  %v", before, got)
	}
}

func TestRollingBackTheJournalFirstLeavesNothingToRollBack(t *testing.T) {
	db := emptyDB(t, 2)
	mustExec(t, db, readMigration(t, "0027_audit.up.sql"))
	mustExec(t, db, readMigration(t, denialUp))
	mustExec(t, db, readMigration(t, "0027_audit.down.sql"))
	mustExec(t, db, readMigration(t, denialDown))
	if got := catalog(t, db); len(got) != 0 {
		t.Fatalf("objects left: %v", got)
	}
}

// 0046 does not rewrite audit_purge_before and does not depend on its text, so
// the floor of 0028 and the purge of the counters both hold in either order.
func TestDenialMigrationComposesWithThePurgeFloorInAnyOrder(t *testing.T) {
	orders := map[string][]string{
		"0027, 0028, 0046": {"floor", "denial"},
		"0027, 0046, 0028": {"denial", "floor"},
	}
	for name, steps := range orders {
		t.Run(name, func(t *testing.T) {
			db := emptyDB(t, 4)
			mustExec(t, db, readMigration(t, "0027_audit.up.sql"))
			for _, s := range steps {
				if s == "floor" {
					mustExec(t, db, readMigration(t, up28))
				} else {
					mustExec(t, db, readMigration(t, denialUp))
				}
			}
			now := time.Now().UTC()
			old := now.Add(-40 * 24 * time.Hour)
			recent := now.Add(-2 * 24 * time.Hour)
			app, err := pgstore.NewDenialAppender(db, pgstore.DenialOptions{Window: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			// An old window with 3 refusals, a recent one with 3.
			for _, at := range []time.Time{old, old.Add(time.Second), old.Add(2 * time.Second), recent, recent.Add(time.Second), recent.Add(2 * time.Second)} {
				if err := app.Append(ctx, event(t, tenantAID, aliceID, at)); err != nil {
					t.Fatal(err)
				}
			}
			if count(t, db, "audit_events") != 2 || count(t, db, "audit_denial_windows") != 2 {
				t.Fatalf("setup: %d events, %d counters", count(t, db, "audit_events"), count(t, db, "audit_denial_windows"))
			}

			// The floor of 0028 still refuses a cutoff younger than 30 days, and a
			// refused purge removes neither an event nor a counter.
			if _, err := db.Exec(`SELECT audit_purge_before($1)`, now.Add(-24*time.Hour)); err == nil {
				t.Fatal("the 30 day floor of the purge is gone")
			}
			if count(t, db, "audit_events") != 2 || count(t, db, "audit_denial_windows") != 2 {
				t.Fatal("a refused purge removed rows")
			}

			// An allowed purge removes the old event and its counter, only.
			var n int
			scanArgs(t, db, `SELECT audit_purge_before($1)`, []any{now.Add(-31 * 24 * time.Hour)}, &n)
			if n != 1 {
				t.Fatalf("purged %d events, want 1", n)
			}
			if got := count(t, db, "audit_events"); got != 1 {
				t.Fatalf("events left = %d", got)
			}
			var occ int
			var last time.Time
			mustScan(t, db, `SELECT occurrences, last_seen_at FROM audit_denial_windows`, &occ, &last)
			if occ != 3 || last.Before(recent) {
				t.Fatalf("the surviving counter is not the recent one: occurrences=%d last=%v", occ, last)
			}
		})
	}
}

// A counter lives and dies with the first event it counts: whatever the cutoff,
// the purge removes the counters of the events it removes and no other, and
// leaves none behind.
func TestCountersAreRemovedWithTheirFirstEventOnly(t *testing.T) {
	db := openDB(t, 4)
	now := time.Now().UTC()
	cutoff := now.Add(-10 * 24 * time.Hour)
	app, err := pgstore.NewDenialAppender(db, pgstore.DenialOptions{Window: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	old := cutoff.Add(-5 * 24 * time.Hour)
	young := cutoff.Add(3 * 24 * time.Hour)
	for _, c := range []struct {
		ten, actor string
		at         time.Time
	}{
		{tenantAID, aliceID, old}, {tenantAID, aliceID, old.Add(time.Second)}, // expired, one repeat
		{tenantBID, bobID, old},                                               // expired, no repeat
		{tenantAID, bobID, young}, {tenantAID, bobID, young.Add(time.Second)}, // kept, one repeat
	} {
		if err := app.Append(ctx, event(t, c.ten, c.actor, c.at)); err != nil {
			t.Fatal(err)
		}
	}
	if count(t, db, "audit_events") != 3 || count(t, db, "audit_denial_windows") != 3 {
		t.Fatalf("setup: %d events, %d counters", count(t, db, "audit_events"), count(t, db, "audit_denial_windows"))
	}

	var n int
	scanArgs(t, db, `SELECT audit_purge_before($1)`, []any{cutoff}, &n)
	if n != 2 {
		t.Fatalf("purged %d events, want 2", n)
	}
	var orphans, kept, occ int
	mustScan(t, db, `SELECT count(*) FROM audit_denial_windows w WHERE NOT EXISTS (SELECT 1 FROM audit_events e WHERE e.id = w.first_event_id)`, &orphans)
	mustScan(t, db, `SELECT count(*), coalesce(max(occurrences), 0) FROM audit_denial_windows`, &kept, &occ)
	if orphans != 0 || kept != 1 || occ != 2 {
		t.Fatalf("orphan counters=%d, counters left=%d (occurrences %d), want 0 and 1 counter of 2", orphans, kept, occ)
	}
}

func TestAnEmptyPurgeLeavesTheCountersAlone(t *testing.T) {
	db := openDB(t, 4)
	app, _ := pgstore.NewDenialAppender(db, pgstore.DenialOptions{})
	for i := 0; i < 3; i++ {
		if err := app.Append(ctx, event(t, tenantAID, aliceID, base.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	scanArgs(t, db, `SELECT audit_purge_before($1)`, []any{base.Add(-time.Hour)}, &n)
	if n != 0 || count(t, db, "audit_denial_windows") != 1 || count(t, db, "audit_events") != 1 {
		t.Fatalf("purged %d, %d counters, %d events", n, count(t, db, "audit_denial_windows"), count(t, db, "audit_events"))
	}
}

func scanArgs(t testing.TB, db *sql.DB, q string, args []any, dst ...any) {
	t.Helper()
	if err := db.QueryRow(q, args...).Scan(dst...); err != nil {
		t.Fatal(err)
	}
}
