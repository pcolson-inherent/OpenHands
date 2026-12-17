package pgstore_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/pgstore"
)

const (
	up27   = "0027_audit.up.sql"
	down27 = "0027_audit.down.sql"
	up28   = "0028_audit_purge_minimum_retention.up.sql"
	down28 = "0028_audit_purge_minimum_retention.down.sql"

	// What the SQL function computes its floor from: a statement clock and a
	// fixed number of hours, so that a daylight saving change in the session
	// time zone cannot move the bound.
	atFloor = `statement_timestamp() - interval '720 hours'`
)

// invalidParameter is the SQLSTATE of a refused cutoff.
const invalidParameter = "22023"

func sqlState(err error) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code
	}
	return ""
}

// platformRoles creates the two roles of a deployment on database name: one for
// the gateway (INSERT, SELECT) and one for the purge job (EXECUTE only).
func platformRoles(t *testing.T, admin *sql.DB, name string) (app, platform string) {
	t.Helper()
	suffix := strings.ReplaceAll(name, "auditstore_", "")
	app, platform = "floor_app_"+suffix, "floor_platform_"+suffix
	for _, r := range []string{app, platform} {
		mustExec(t, admin, fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD 'pw-%s'`, r, r))
		t.Cleanup(func() {
			if a, err := sql.Open("pgx", dsn("postgres", pgPassword, "postgres")); err == nil {
				_, _ = a.Exec(fmt.Sprintf(`DROP ROLE IF EXISTS %s`, r))
				a.Close()
			}
		})
	}
	mustExec(t, admin, fmt.Sprintf(`GRANT INSERT, SELECT ON audit_events TO %s`, app))
	mustExec(t, admin, fmt.Sprintf(`GRANT EXECUTE ON FUNCTION audit_purge_before(timestamptz) TO %s`, platform))
	return app, platform
}

// seedAges inserts one event per age, using the clock of the database, and
// returns nothing: tests count rows.
func seedAges(t *testing.T, admin *sql.DB, ages ...string) {
	t.Helper()
	for _, age := range ages {
		mustExec(t, admin, `INSERT INTO audit_events (id, occurred_at, tenant_id, actor_id, correlation_id, operation, outcome, reason, resource_type)
			VALUES (gen_random_uuid(), clock_timestamp() - $1::interval, $2, $3, $4, 'session.read', 'deny', 'session_private', 'session')`,
			age, tenantAID, aliceID, corrHex)
	}
}

// functionState is everything about audit_purge_before that a migration must
// keep or restore: who owns it, how it runs and who may call it.
type functionState struct {
	Owner, ACL, Config, Comment string
	SecurityDefiner             bool
	Definition                  string
}

func readFunction(t *testing.T, db *sql.DB) functionState {
	t.Helper()
	var s functionState
	err := db.QueryRow(`
		SELECT pg_get_userbyid(p.proowner), coalesce(p.proacl::text, ''), coalesce(p.proconfig::text, ''),
		       coalesce(obj_description(p.oid, 'pg_proc'), ''), p.prosecdef, pg_get_functiondef(p.oid)
		FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = 'public' AND p.proname = 'audit_purge_before'`).
		Scan(&s.Owner, &s.ACL, &s.Config, &s.Comment, &s.SecurityDefiner, &s.Definition)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The floor lives in SQL: a role that holds nothing but EXECUTE and calls the
// function by hand meets the same limit as the command does.
func TestPurgeFunctionRefusesCutoffsYoungerThanThirtyDays(t *testing.T) {
	name, admin := newDatabase(t, 4)
	mustExec(t, admin, readMigration(t, up27))
	mustExec(t, admin, readMigration(t, up28))
	_, platform := platformRoles(t, admin, name)
	db := rolePool(t, name, platform)
	seedAges(t, admin, "40 days", "29 days", "1 hour")

	for label, cutoff := range map[string]string{
		"one microsecond inside the bound": atFloor + ` + interval '1 microsecond'`,
		"29 days":                          `statement_timestamp() - interval '29 days'`,
		"now":                              `statement_timestamp()`,
		"the future":                       `statement_timestamp() + interval '1 day'`,
		"infinity":                         `'infinity'::timestamptz`,
		"null":                             `NULL::timestamptz`,
	} {
		_, err := db.Exec(`SELECT audit_purge_before(` + cutoff + `)`)
		if sqlState(err) != invalidParameter {
			t.Errorf("%s: SQLSTATE %q (%v), want %s", label, sqlState(err), err, invalidParameter)
		}
	}
	if n := count(t, admin, "audit_events"); n != 3 {
		t.Fatalf("a refused purge deleted rows: %d left, want 3", n)
	}

	// The bound itself is allowed, and so is anything older, -infinity included.
	var deleted int64
	if err := db.QueryRow(`SELECT audit_purge_before(` + atFloor + `)`).Scan(&deleted); err != nil || deleted != 1 {
		t.Fatalf("a cutoff exactly 30 days old: deleted %d, %v; want 1", deleted, err)
	}
	if err := db.QueryRow(`SELECT audit_purge_before('-infinity'::timestamptz)`).Scan(&deleted); err != nil || deleted != 0 {
		t.Fatalf("-infinity: deleted %d, %v; want 0", deleted, err)
	}
	if n := count(t, admin, "audit_events"); n != 2 {
		t.Fatalf("%d rows left, want the two younger than 30 days", n)
	}
}

func TestPurgeFloorIgnoresTheSessionTimeZone(t *testing.T) {
	name, admin := newDatabase(t, 4)
	mustExec(t, admin, readMigration(t, up27))
	mustExec(t, admin, readMigration(t, up28))
	_, platform := platformRoles(t, admin, name)
	db := rolePool(t, name, platform)

	for _, zone := range []string{"UTC", "Pacific/Auckland", "America/New_York"} {
		conn, err := db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.ExecContext(context.Background(), `SET TIME ZONE '`+zone+`'`); err != nil {
			t.Fatal(err)
		}
		var n int64
		if err := conn.QueryRowContext(context.Background(), `SELECT audit_purge_before(`+atFloor+`)`).Scan(&n); err != nil {
			t.Errorf("%s: the bound is refused: %v", zone, err)
		}
		_, err = conn.ExecContext(context.Background(), `SELECT audit_purge_before(`+atFloor+` + interval '1 microsecond')`)
		if sqlState(err) != invalidParameter {
			t.Errorf("%s: one microsecond inside the bound: %v", zone, err)
		}
		conn.Close()
	}
}

// The checks are the function's own: neither a flag set by the caller nor a
// transaction that began long ago loosens them, and a refusal leaves the rows
// and the purge flag as they were.
func TestRefusedPurgeRollsBackAndLeavesNoFlag(t *testing.T) {
	name, admin := newDatabase(t, 4)
	mustExec(t, admin, readMigration(t, up27))
	mustExec(t, admin, readMigration(t, up28))
	_, platform := platformRoles(t, admin, name)
	db := rolePool(t, name, platform)
	seedAges(t, admin, "40 days", "1 hour")

	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`SET LOCAL audit.purge = 'on'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`SELECT audit_purge_before(statement_timestamp())`); sqlState(err) != invalidParameter {
		t.Fatalf("refusal: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	if n := count(t, admin, "audit_events"); n != 2 {
		t.Fatalf("%d rows left, want 2", n)
	}
	var flag string
	if err := db.QueryRow(`SELECT coalesce(current_setting('audit.purge', true), '')`).Scan(&flag); err != nil || flag == "on" {
		t.Fatalf("the purge flag is %q after the rollback (%v)", flag, err)
	}

	// A purge that succeeds inside a transaction that is then rolled back
	// restores the rows too.
	tx, _ = db.Begin()
	var n int64
	if err := tx.QueryRow(`SELECT audit_purge_before(` + atFloor + `)`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d, %v", n, err)
	}
	_ = tx.Rollback()
	if got := count(t, admin, "audit_events"); got != 2 {
		t.Fatalf("a rolled back purge left %d rows, want 2", got)
	}
}

// 0028 only replaces the body: owner, SECURITY DEFINER, search path and the
// grants of the platform role are untouched, and the gateway role still
// cannot purge.
func TestMigrationKeepsTheRestrictedRights(t *testing.T) {
	name, admin := newDatabase(t, 4)
	mustExec(t, admin, readMigration(t, up27))
	app, platform := platformRoles(t, admin, name)
	before := readFunction(t, admin)

	mustExec(t, admin, readMigration(t, up28))
	after := readFunction(t, admin)

	if before.Owner != after.Owner || before.ACL != after.ACL || before.Config != after.Config || before.SecurityDefiner != after.SecurityDefiner {
		t.Fatalf("rights changed.\nbefore: %+v\nafter:  %+v", before, after)
	}
	if !after.SecurityDefiner || !strings.Contains(after.Config, "search_path=pg_catalog, pg_temp") {
		t.Fatalf("the function lost its definer rights or its search path: %+v", after)
	}
	// An ACL entry without a role name is PUBLIC.
	if strings.Contains(after.ACL, "{=") || strings.Contains(after.ACL, ",=") {
		t.Fatalf("PUBLIC can execute the function: %s", after.ACL)
	}
	if before.Definition == after.Definition {
		t.Fatal("the migration did not change the function")
	}
	appDB := rolePool(t, name, app)
	if _, err := appDB.Exec(`SELECT audit_purge_before(` + atFloor + `)`); sqlState(err) != "42501" {
		t.Fatalf("the gateway role: %v, want insufficient_privilege", err)
	}
	platformDB := rolePool(t, name, platform)
	if _, err := platformDB.Exec(`SELECT audit_purge_before(` + atFloor + `)`); err != nil {
		t.Fatalf("the platform role lost its grant: %v", err)
	}
	if _, err := platformDB.Exec(`DELETE FROM audit_events`); err == nil {
		t.Fatal("the platform role deletes outside the function")
	}
}

// 0027 alone keeps its behaviour: the floor comes only with 0028.
func TestMigration0027AloneAcceptsAnyCutoff(t *testing.T) {
	name, admin := newDatabase(t, 4)
	mustExec(t, admin, readMigration(t, up27))
	_, platform := platformRoles(t, admin, name)
	seedAges(t, admin, "1 hour")

	var n int64
	err := rolePool(t, name, platform).QueryRow(`SELECT audit_purge_before(statement_timestamp())`).Scan(&n)

	if err != nil || n != 1 {
		t.Fatalf("0027 alone: deleted %d, %v; want 1", n, err)
	}
}

func TestMigration0028RequiresAndRollsBackToTheJournal(t *testing.T) {
	t.Run("refuses a database without 0027 and leaves nothing", func(t *testing.T) {
		db := emptyDB(t, 2)
		if _, err := db.Exec(readMigration(t, up28)); err == nil {
			t.Fatal("0028 applied without 0027")
		}
		if left := catalog(t, db); len(left) != 0 {
			t.Fatalf("a refused migration left objects: %v", left)
		}
	})

	t.Run("down restores 0027 byte for byte, keeps rows and grants, and up reapplies", func(t *testing.T) {
		name, admin := newDatabase(t, 4)
		mustExec(t, admin, readMigration(t, "0001_identity_tenancy.up.sql"))
		mustExec(t, admin, readMigration(t, up27))
		_, platform := platformRoles(t, admin, name)
		seedAges(t, admin, "1 hour")
		with27, catalog27 := readFunction(t, admin), catalog(t, admin)

		mustExec(t, admin, readMigration(t, up28))
		with28, catalog28 := readFunction(t, admin), catalog(t, admin)
		if !reflect.DeepEqual(catalog27, catalog28) {
			t.Fatalf("0028 added or dropped objects.\n0027: %v\n0028: %v", catalog27, catalog28)
		}
		mustExec(t, admin, readMigration(t, up28)) // applying twice is harmless
		if !reflect.DeepEqual(with28, readFunction(t, admin)) {
			t.Fatal("applying 0028 twice changed the function")
		}

		mustExec(t, admin, readMigration(t, down28))
		if got := readFunction(t, admin); !reflect.DeepEqual(with27, got) {
			t.Fatalf("the rollback did not restore 0027.\nwant: %+v\ngot:  %+v", with27, got)
		}
		if got := catalog(t, admin); !reflect.DeepEqual(catalog27, got) {
			t.Fatalf("the rollback changed the schema: %v", got)
		}
		mustExec(t, admin, readMigration(t, down28)) // and so is rolling back twice
		if n := count(t, admin, "audit_events"); n != 1 {
			t.Fatalf("the rollback touched the journal: %d rows", n)
		}
		var n int64
		if err := rolePool(t, name, platform).QueryRow(`SELECT audit_purge_before(statement_timestamp())`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("after the rollback the platform role purges %d, %v; want 1", n, err)
		}

		mustExec(t, admin, readMigration(t, up28))
		if got := readFunction(t, admin); !reflect.DeepEqual(with28, got) {
			t.Fatalf("the reapplied function differs.\nfirst: %+v\nagain: %+v", with28, got)
		}
	})

	t.Run("rolling 0027 back first still leaves nothing, and 0028 down then does nothing", func(t *testing.T) {
		db := emptyDB(t, 2)
		mustExec(t, db, readMigration(t, up27))
		mustExec(t, db, readMigration(t, up28))

		mustExec(t, db, readMigration(t, down27))
		if left := catalog(t, db); len(left) != 0 {
			t.Fatalf("rolling back 0027 over 0028 left objects: %v", left)
		}
		mustExec(t, db, readMigration(t, down28))
		if left := catalog(t, db); len(left) != 0 {
			t.Fatalf("0028 down brought the function back: %v", left)
		}
	})
}

// The Go side meets the same refusal as a typed error, and the clock of the
// caller is compared with the clock the database applies.
func TestStoreReportsARefusedCutoffAndFollowsTheDatabaseClock(t *testing.T) {
	name, admin := newDatabase(t, 4)
	mustExec(t, admin, readMigration(t, up27))
	mustExec(t, admin, readMigration(t, up28))
	_, platform := platformRoles(t, admin, name)
	store, _ := pgstore.New(rolePool(t, name, platform))
	retention, err := audit.NewRetention(audit.MinRetention)
	if err != nil {
		t.Fatal(err)
	}

	var dbNow time.Time
	before := time.Now()
	if err := admin.QueryRow(`SELECT clock_timestamp()`).Scan(&dbNow); err != nil {
		t.Fatal(err)
	}
	after := time.Now()
	if dbNow.Before(before.Add(-time.Second)) || dbNow.After(after.Add(time.Second)) {
		t.Fatalf("the clock of the database (%v) is not within a second of the test clock (%v to %v): the checks below would prove nothing", dbNow, before, after)
	}
	seedAges(t, admin, "31 days", "29 days")

	// A caller whose clock is one minute ahead of the database cuts one minute
	// too young: the database refuses.
	n, err := audit.Purge(context.Background(), store, retention, time.Now().Add(time.Minute))
	if !errors.Is(err, audit.ErrInvalidRetention) || n != 0 {
		t.Fatalf("a caller clock ahead: deleted %d, %v; want ErrInvalidRetention", n, err)
	}
	if got := count(t, admin, "audit_events"); got != 2 {
		t.Fatalf("%d rows left after the refusal, want 2", got)
	}

	// A caller that is behind or on time is accepted at the minimum.
	n, err = audit.Purge(context.Background(), store, retention, time.Now())
	if err != nil || n != 1 {
		t.Fatalf("a caller clock on time: deleted %d, %v; want 1", n, err)
	}
	n, err = audit.Purge(context.Background(), store, retention, time.Now().Add(-time.Minute))
	if err != nil || n != 0 {
		t.Fatalf("a caller clock behind: deleted %d, %v; want 0", n, err)
	}
}
