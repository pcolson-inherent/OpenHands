package pgstore_test

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

func membershipsSchema(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`
		SELECT 'column ' || column_name || ' ' || data_type || ' ' || is_nullable || ' ' || coalesce(column_default, '')
		FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'memberships'
		UNION ALL
		SELECT 'constraint ' || conname || ': ' || pg_get_constraintdef(oid)
		FROM pg_constraint
		WHERE conrelid = 'memberships'::regclass
		UNION ALL
		SELECT 'trigger ' || tgname || ': ' || pg_get_triggerdef(oid)
		FROM pg_trigger
		WHERE tgrelid = 'memberships'::regclass AND NOT tgisinternal
		ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("memberships table is missing")
	}
	return out
}

func TestMigrationUpDownRoundTripPreservesExistingSchema(t *testing.T) {
	db := emptyDB(t, 4)
	applyMigrations(t, db, "0001_identity_tenancy.up.sql", "0002_groups.up.sql")
	before := catalog(t, db)
	beforeMemberships := membershipsSchema(t, db)

	applyMigrations(t, db, "0011_group_sync.up.sql")
	during := catalog(t, db)
	if reflect.DeepEqual(before, during) {
		t.Fatal("the migration created nothing")
	}
	if after := membershipsSchema(t, db); !reflect.DeepEqual(beforeMemberships, after) {
		t.Fatalf("migration changed memberships schema.\nbefore: %v\nafter:  %v", beforeMemberships, after)
	}

	// Leave rows behind, including a synchronized membership, so the rollback
	// has to drop populated tables.
	mustExec(t, db, `BEGIN;
		INSERT INTO users (id) VALUES ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa');
		INSERT INTO external_references (user_id, issuer, subject)
			VALUES ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'https://issuer.example', 'subject');
		INSERT INTO tenants (id, kind, name)
			VALUES ('11111111-1111-4111-8111-111111111111', 'group', 'Group test');
		INSERT INTO memberships (tenant_id, user_id, role)
			VALUES ('11111111-1111-4111-8111-111111111111', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'owner');
		INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
			VALUES ('11111111-1111-4111-8111-111111111111', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'member', now() + interval '1 hour');
		COMMIT;`)

	applyMigrations(t, db, "0011_group_sync.down.sql")
	if after := catalog(t, db); !reflect.DeepEqual(before, after) {
		t.Fatalf("rollback left or removed objects.\nbefore: %v\nafter:  %v", before, after)
	}
	if after := membershipsSchema(t, db); !reflect.DeepEqual(beforeMemberships, after) {
		t.Fatalf("rollback changed memberships schema.\nbefore: %v\nafter:  %v", beforeMemberships, after)
	}

	// A second rollback is harmless and leaves the existing schema untouched.
	applyMigrations(t, db, "0011_group_sync.down.sql")
	if again := catalog(t, db); !reflect.DeepEqual(before, again) {
		t.Fatalf("second rollback changed schema.\nbefore: %v\nafter:  %v", before, again)
	}

	// The migration applies again cleanly.
	applyMigrations(t, db, "0011_group_sync.up.sql")
	if again := catalog(t, db); !reflect.DeepEqual(during, again) {
		t.Fatalf("reapplied schema differs.\nfirst: %v\nagain: %v", during, again)
	}
}

func expectTxError(t *testing.T, db *sql.DB, run func(tx *sql.Tx) error) {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := run(tx); err == nil {
		t.Fatal("invalid state was accepted")
	}
}

func TestSchemaRefusesInvalidSynchronizedMemberships(t *testing.T) {
	db := openDB(t, 4)
	f := newFixture(t, db)
	alice := testUser(t, 1)
	tA, personal := testTenant(t, 10), testTenant(t, 11)
	if err := f.SeedAccount(fixtureIssuer, "alice", alice); err != nil {
		t.Fatal(err)
	}
	if err := f.SeedTenant(tA, access.KindGroup); err != nil {
		t.Fatal(err)
	}
	if err := f.SeedTenant(personal, access.KindPersonal); err != nil {
		t.Fatal(err)
	}
	future := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	insertSynced := func(tx *sql.Tx, tenantID, userID, role string, expires any) error {
		_, err := tx.Exec(`
			INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
			VALUES ($1::uuid, $2::uuid, $3, $4::timestamptz)`,
			tenantID, userID, role, expires)
		return err
	}

	cases := map[string]func(tx *sql.Tx) error{
		"owner role": func(tx *sql.Tx) error {
			return insertSynced(tx, tA.String(), alice.String(), "owner", future)
		},
		"unknown role": func(tx *sql.Tx) error {
			return insertSynced(tx, tA.String(), alice.String(), "superuser", future)
		},
		"null expiry": func(tx *sql.Tx) error {
			return insertSynced(tx, tA.String(), alice.String(), "member", nil)
		},
		"duplicate synchronized pair": func(tx *sql.Tx) error {
			if err := insertSynced(tx, tA.String(), alice.String(), "member", future); err != nil {
				return err
			}
			return insertSynced(tx, tA.String(), alice.String(), "reader", future)
		},
		"personal tenant target": func(tx *sql.Tx) error {
			return insertSynced(tx, personal.String(), alice.String(), "admin", future)
		},
		"missing tenant": func(tx *sql.Tx) error {
			return insertSynced(tx, testTenant(t, 99).String(), alice.String(), "admin", future)
		},
		"missing user": func(tx *sql.Tx) error {
			return insertSynced(tx, tA.String(), testUser(t, 404).String(), "admin", future)
		},
		"move synchronized row to a personal tenant": func(tx *sql.Tx) error {
			if err := insertSynced(tx, tA.String(), alice.String(), "admin", future); err != nil {
				return err
			}
			_, err := tx.Exec(
				`UPDATE synced_memberships SET tenant_id = $1::uuid WHERE tenant_id = $2::uuid AND user_id = $3::uuid`,
				personal.String(), tA.String(), alice.String())
			return err
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			expectTxError(t, db, run)
		})
	}
	if n := count(t, db, "synced_memberships"); n != 0 {
		t.Errorf("rejected cases left %d synchronized row(s)", n)
	}
}

func viewColumns(t *testing.T, db *sql.DB, view string) []string {
	t.Helper()
	rows, err := db.Query(`
		SELECT column_name
		FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = $1
		ORDER BY ordinal_position`, view)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestEffectiveMembershipsViewExposesOneStrongestActiveRowPerPair(t *testing.T) {
	db := openDB(t, 8)
	f := newFixture(t, db)
	alice := testUser(t, 1)
	tA, tB, tC := testTenant(t, 10), testTenant(t, 11), testTenant(t, 12)
	personal := testTenant(t, 13)
	if err := f.SeedAccount(fixtureIssuer, "alice", alice); err != nil {
		t.Fatal(err)
	}
	for _, id := range []tenant.ID{tA, tB, tC} {
		if err := f.SeedTenant(id, access.KindGroup); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.SeedTenant(personal, access.KindPersonal); err != nil {
		t.Fatal(err)
	}
	for _, m := range []groupsync.Membership{
		{TenantID: tA, UserID: alice, Role: access.RoleReader, Source: groupsync.SourceManual},
		{TenantID: tB, UserID: alice, Role: access.RoleOwner, Source: groupsync.SourceManual},
	} {
		if err := f.SeedManual(m); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := replaceMemberships(f, alice, []groupsync.Grant{
		{TenantID: tA, Role: access.RoleAdmin, ExpiresAt: now.Add(time.Hour)},
		{TenantID: tB, Role: access.RoleReader, ExpiresAt: now.Add(time.Hour)},
		{TenantID: tC, Role: access.RoleMember, ExpiresAt: now.Add(-time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}

	wantColumns := []string{"tenant_id", "user_id", "role"}
	if got := viewColumns(t, db, "effective_memberships"); !reflect.DeepEqual(got, wantColumns) {
		t.Fatalf("effective_memberships columns = %v, want %v", got, wantColumns)
	}

	rows, err := db.Query(`
		SELECT tenant_id::text, role
		FROM effective_memberships
		WHERE user_id = $1::uuid
		ORDER BY tenant_id::text`, alice.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	effective := map[string]string{}
	for rows.Next() {
		var tenantID, role string
		if err := rows.Scan(&tenantID, &role); err != nil {
			t.Fatal(err)
		}
		effective[tenantID] = role
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		tA.String(): "admin", // manual reader beaten by active synchronized admin
		tB.String(): "owner", // manual owner beats synchronized reader
	}
	if !reflect.DeepEqual(effective, want) {
		t.Fatalf("effective memberships for alice = %v, want %v", effective, want)
	}

	var duplicates int
	if err := db.QueryRow(`
		SELECT count(*) FROM (
			SELECT tenant_id, user_id FROM effective_memberships
			GROUP BY tenant_id, user_id HAVING count(*) > 1
		) AS d`).Scan(&duplicates); err != nil {
		t.Fatal(err)
	}
	if duplicates != 0 {
		t.Errorf("effective_memberships returned %d duplicated pairs", duplicates)
	}

	var personalRole string
	var personalCount int
	if err := db.QueryRow(
		`SELECT count(*), min(role) FROM effective_memberships WHERE tenant_id = $1::uuid`,
		personal.String()).Scan(&personalCount, &personalRole); err != nil {
		t.Fatal(err)
	}
	if personalCount != 1 || personalRole != string(access.RoleOwner) {
		t.Errorf("personal tenant effective rows = %d with min role %q, want one manual owner", personalCount, personalRole)
	}

	// A statement after expiry must not inherit the transaction start time.
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(
		`UPDATE synced_memberships SET expires_at = statement_timestamp() WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		tC.String(), alice.String()); err != nil {
		t.Fatal(err)
	}
	var atBoundary int
	if err := tx.QueryRow(
		`SELECT count(*) FROM effective_memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		tC.String(), alice.String()).Scan(&atBoundary); err != nil {
		t.Fatal(err)
	}
	if atBoundary != 0 {
		t.Errorf("synchronized membership at exact expiry appears %d time(s) in the view", atBoundary)
	}
	if _, err := tx.Exec(
		`UPDATE synced_memberships SET expires_at = statement_timestamp() + interval '1 minute' WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		tC.String(), alice.String()); err != nil {
		t.Fatal(err)
	}
	var afterBoundary int
	if err := tx.QueryRow(
		`SELECT count(*) FROM effective_memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		tC.String(), alice.String()).Scan(&afterBoundary); err != nil {
		t.Fatal(err)
	}
	if afterBoundary != 1 {
		t.Errorf("synchronized membership after exact expiry appears %d time(s) in the view, want 1", afterBoundary)
	}
}

func TestSyncedWritesSerializeWithGroupReaders(t *testing.T) {
	db := openDB(t, 8)
	f := newFixture(t, db)
	user, team := testUser(t, 1), testTenant(t, 10)
	if err := f.SeedAccount(fixtureIssuer, "alice", user); err != nil {
		t.Fatal(err)
	}
	if err := f.SeedTenant(team, access.KindGroup); err != nil {
		t.Fatal(err)
	}
	if err := replaceMemberships(f, user, []groupsync.Grant{{TenantID: team, Role: access.RoleMember, ExpiresAt: time.Now().Add(time.Minute)}}); err != nil {
		t.Fatal(err)
	}
	reader, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Rollback()
	if _, err := reader.Exec("SELECT id FROM tenants WHERE id=$1 FOR SHARE", team.String()); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"DELETE FROM synced_memberships WHERE tenant_id=$1", "UPDATE synced_memberships SET role='admin' WHERE tenant_id=$1"} {
		writer, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = writer.Exec("SET LOCAL lock_timeout='200ms'"); err != nil {
			t.Fatal(err)
		}
		_, err = writer.Exec(query, team.String())
		writer.Rollback()
		var state interface{ SQLState() string }
		if !errors.As(err, &state) || state.SQLState() != "55P03" {
			t.Errorf("write bypassed group lock: %v", err)
		}
	}
}
