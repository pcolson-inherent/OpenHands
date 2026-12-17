package pgstore_test

import (
	"reflect"
	"testing"
)

func TestMigrationAppliesAloneAndRollbackLeavesNoObject(t *testing.T) {
	db := emptyDB(t, 4)
	if before := catalog(t, db); len(before) != 0 {
		t.Fatalf("a new database is not empty: %v", before)
	}

	mustExec(t, db, readMigration(t, "0027_audit.up.sql"))
	during := catalog(t, db)
	if len(during) == 0 {
		t.Fatal("the migration created nothing")
	}
	// A journal with rows: the rollback must cope with data.
	mustExec(t, db, `INSERT INTO audit_events (id, occurred_at, tenant_id, actor_id, correlation_id, operation, outcome, reason, resource_type)
		VALUES (gen_random_uuid(), now(), $1, $2, $3, 'session.read', 'deny', 'session_private', 'session')`, tenantAID, aliceID, corrHex)

	mustExec(t, db, readMigration(t, "0027_audit.down.sql"))
	if left := catalog(t, db); len(left) != 0 {
		t.Fatalf("the rollback left objects: %v", left)
	}
	mustExec(t, db, readMigration(t, "0027_audit.down.sql")) // nothing left: no error

	mustExec(t, db, readMigration(t, "0027_audit.up.sql"))
	if again := catalog(t, db); !reflect.DeepEqual(during, again) {
		t.Fatalf("the reapplied schema differs.\nfirst: %v\nagain: %v", during, again)
	}
	if n := count(t, db, "audit_events"); n != 0 {
		t.Fatalf("a reapplied migration starts with %d rows", n)
	}
}

func TestRollbackLeavesTheIdentitySchemaUntouched(t *testing.T) {
	db := emptyDB(t, 4)
	mustExec(t, db, readMigration(t, "0001_identity_tenancy.up.sql"))
	identity := catalog(t, db)

	mustExec(t, db, readMigration(t, "0027_audit.up.sql"))
	if reflect.DeepEqual(identity, catalog(t, db)) {
		t.Fatal("the migration created nothing")
	}
	mustExec(t, db, readMigration(t, "0027_audit.down.sql"))

	if after := catalog(t, db); !reflect.DeepEqual(identity, after) {
		t.Fatalf("the rollback changed the identity schema.\nbefore: %v\nafter:  %v", identity, after)
	}
}

func TestMigrationIsAtomic(t *testing.T) {
	db := emptyDB(t, 4)
	// A name clash half way through the script must leave nothing behind.
	mustExec(t, db, `CREATE FUNCTION audit_purge_before(timestamptz) RETURNS bigint LANGUAGE sql AS 'SELECT 0::bigint'`)
	before := catalog(t, db)

	if _, err := db.Exec(readMigration(t, "0027_audit.up.sql")); err == nil {
		t.Fatal("the migration succeeded over a clashing object")
	}

	if after := catalog(t, db); !reflect.DeepEqual(before, after) {
		t.Fatalf("a failed migration left objects.\nbefore: %v\nafter:  %v", before, after)
	}
}
