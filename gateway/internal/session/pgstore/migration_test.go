package pgstore_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// earlierMigrations returns the up migrations that come before 0003 in the
// tree under test (0001 identity, 0002 when it exists), in order.
func earlierMigrations(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(filepath.FromSlash(migrationsDir), "000[12]_*.up.sql"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	return files
}

func mustExec(t *testing.T, db *sql.DB, query string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := db.ExecContext(ctx, query); err != nil {
		t.Fatalf("%v\n--\n%.200s", err, query)
	}
}

func TestMigrationRollbackLeavesNoObjectAndTheOthersUntouched(t *testing.T) {
	db := emptyDB(t, 4)
	for _, f := range earlierMigrations(t) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		mustExec(t, db, string(b))
	}
	before := catalog(t, db)

	mustExec(t, db, readMigration(t, "0003_sessions.up.sql"))
	during := catalog(t, db)
	if reflect.DeepEqual(before, during) {
		t.Fatal("the migration created nothing")
	}
	// Leave rows behind: the rollback must cope with data.
	mustExec(t, db, `INSERT INTO web_sessions (id, issuer, subject, sealed_tokens, created_at, rotated_at, last_seen_at, expires_at)
		VALUES ('s', 'i', 'u', '\x01', now(), now(), now(), now());
		INSERT INTO web_session_keys (key, session_id, slot) VALUES ('k', 's', 0);
		INSERT INTO oidc_login_transactions (key, sealed, expires_at) VALUES ('t', decode(repeat('00', 40), 'hex'), now())`)

	mustExec(t, db, readMigration(t, "0003_sessions.down.sql"))
	if after := catalog(t, db); !reflect.DeepEqual(before, after) {
		t.Fatalf("rollback left or removed objects.\nbefore: %v\nafter:  %v", before, after)
	}

	// And the migration applies again, cleanly, on the rolled back database.
	mustExec(t, db, readMigration(t, "0003_sessions.up.sql"))
	if again := catalog(t, db); !reflect.DeepEqual(during, again) {
		t.Fatalf("reapplied schema differs.\nfirst: %v\nagain: %v", during, again)
	}
}

func TestMigrationAppliesAloneAndRollbackIsIdempotent(t *testing.T) {
	db := emptyDB(t, 4)
	if before := catalog(t, db); len(before) != 0 {
		t.Fatalf("a new database is not empty: %v", before)
	}
	mustExec(t, db, readMigration(t, "0003_sessions.up.sql"))
	mustExec(t, db, readMigration(t, "0003_sessions.down.sql"))
	mustExec(t, db, readMigration(t, "0003_sessions.down.sql")) // nothing left: no error
	if left := catalog(t, db); len(left) != 0 {
		t.Fatalf("objects left: %v", left)
	}
}

func TestSchemaRefusesInvalidStates(t *testing.T) {
	db := openDB(t, 4)
	const session = `INSERT INTO web_sessions (id, issuer, subject, sealed_tokens, created_at, rotated_at, last_seen_at, expires_at)
		VALUES ('%s', 'i', 'u', '\x01', now(), now(), now(), now());`
	ins := func(id string) string { return strings.Replace(session, "%s", id, 1) }

	cases := map[string]string{
		"session without a current key at commit": `BEGIN; ` + ins("s1") + ` COMMIT;`,
		"a previous key without a grace end":      `BEGIN; ` + ins("s1") + ` INSERT INTO web_session_keys (key, session_id, slot) VALUES ('a', 's1', 0), ('b', 's1', 1); COMMIT;`,
		"a current key with a grace end":          `BEGIN; ` + ins("s1") + ` INSERT INTO web_session_keys (key, session_id, slot, valid_until) VALUES ('a', 's1', 0, now()); COMMIT;`,
		"two current keys":                        `BEGIN; ` + ins("s1") + ` INSERT INTO web_session_keys (key, session_id, slot) VALUES ('a', 's1', 0), ('b', 's1', 0); COMMIT;`,
		"a key of an unknown session":             `INSERT INTO web_session_keys (key, session_id, slot) VALUES ('a', 'ghost', 0);`,
		"an unknown slot":                         `BEGIN; ` + ins("s1") + ` INSERT INTO web_session_keys (key, session_id, slot) VALUES ('a', 's1', 2); COMMIT;`,
		"a blank issuer":                          `INSERT INTO web_sessions (id, issuer, subject, sealed_tokens, created_at, rotated_at, last_seen_at, expires_at) VALUES ('s', ' ', 'u', '\x01', now(), now(), now(), now());`,
		"empty sealed tokens":                     `INSERT INTO web_sessions (id, issuer, subject, sealed_tokens, created_at, rotated_at, last_seen_at, expires_at) VALUES ('s', 'i', 'u', '\x', now(), now(), now(), now());`,
		"groups that are not an array":            `INSERT INTO web_sessions (id, issuer, subject, sealed_tokens, groups, created_at, rotated_at, last_seen_at, expires_at) VALUES ('s', 'i', 'u', '\x01', '"x"', now(), now(), now(), now());`,
		"a truncated sealed transaction":          `INSERT INTO oidc_login_transactions (key, sealed, expires_at) VALUES ('t', '\x0102', now());`,
		"an empty transaction key":                `INSERT INTO oidc_login_transactions (key, sealed, expires_at) VALUES ('', decode(repeat('00', 40), 'hex'), now());`,
	}
	for name, stmt := range cases {
		if _, err := db.Exec(stmt); err == nil {
			t.Errorf("%s was accepted", name)
		}
		// A failed COMMIT/statement must leave nothing behind.
		if n := count(t, db, "web_sessions") + count(t, db, "web_session_keys"); n != 0 {
			t.Errorf("%s left %d rows", name, n)
			_, _ = db.Exec(`DELETE FROM web_sessions`)
		}
	}
}

func TestSchemaKeepsAKeyUniqueAcrossSessions(t *testing.T) {
	db := openDB(t, 4)
	mustExec(t, db, `BEGIN;
		INSERT INTO web_sessions (id, issuer, subject, sealed_tokens, created_at, rotated_at, last_seen_at, expires_at)
		VALUES ('s1', 'i', 'u', '\x01', now(), now(), now(), now()), ('s2', 'i', 'u', '\x01', now(), now(), now(), now());
		INSERT INTO web_session_keys (key, session_id, slot) VALUES ('a', 's1', 0), ('b', 's2', 0);
		INSERT INTO web_session_keys (key, session_id, slot, valid_until) VALUES ('p', 's1', 1, now());
		COMMIT;`)
	for name, stmt := range map[string]string{
		"previous key of s2 equal to the current key of s1":  `INSERT INTO web_session_keys (key, session_id, slot, valid_until) VALUES ('a', 's2', 1, now())`,
		"current key of s2 equal to the previous key of s1":  `UPDATE web_session_keys SET key = 'p' WHERE key = 'b'`,
		"previous key of s2 equal to the previous key of s1": `INSERT INTO web_session_keys (key, session_id, slot, valid_until) VALUES ('p', 's2', 1, now())`,
	} {
		if _, err := db.Exec(stmt); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
