package pgstore_test

import (
	"context"
	"database/sql"
	"errors"
	"github.com/jackc/pgx/v5/pgconn"
	"os"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/groups/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

func seedLegacyTenant(t *testing.T, db *sql.DB, id tenant.ID, kind, ownerUserID string, createdAt time.Time) {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()

	if kind == "personal" {
		if _, err := tx.Exec(`
			INSERT INTO tenants (id, kind, personal_owner_user_id, created_at)
			VALUES ($1::uuid, 'personal', $2::uuid, $3)`,
			id.String(), ownerUserID, createdAt.UTC()); err != nil {
			t.Fatalf("seed legacy personal tenant %s: %v", id, err)
		}
	} else {
		if _, err := tx.Exec(`
			INSERT INTO tenants (id, kind, created_at)
			VALUES ($1::uuid, 'group', $2)`,
			id.String(), createdAt.UTC()); err != nil {
			t.Fatalf("seed legacy group tenant %s: %v", id, err)
		}
	}
	if _, err := tx.Exec(`
		INSERT INTO memberships (tenant_id, user_id, role)
		VALUES ($1::uuid, $2::uuid, 'owner')`,
		id.String(), ownerUserID); err != nil {
		t.Fatalf("seed legacy membership %s: %v", id, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit legacy tenant %s: %v", id, err)
	}
}

func columnExists(t *testing.T, db *sql.DB, name string) bool {
	t.Helper()
	var n int
	if err := db.QueryRow(`
		SELECT count(*)
		FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'tenants'
		  AND column_name = $1`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

func constraintExists(t *testing.T, db *sql.DB, name string) bool {
	t.Helper()
	var n int
	if err := db.QueryRow(`
		SELECT count(*)
		FROM pg_constraint c
		JOIN pg_namespace n ON n.oid = c.connamespace
		WHERE n.nspname = current_schema()
		  AND c.conname = $1`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

func TestMigration0002UpgradesExistingGroupsAndConstrainsPersonalTenants(t *testing.T) {
	db := openDBAt0001(t)
	ctx := context.Background()

	seedAccount(t, db, aliceUserID, "alice")
	seedAccount(t, db, bobUserID, "bob")

	oldGroup := mustTenantID(t, groupAID)
	oldPersonal := mustTenantID(t, personalAID)
	seedLegacyTenant(t, db, oldGroup, "group", aliceUserID, baseTime)
	seedLegacyTenant(t, db, oldPersonal, "personal", aliceUserID, baseTime)

	applyMigration(t, db, migration0002Up)

	for _, col := range []string{"name", "updated_at", "archived_at"} {
		if !columnExists(t, db, col) {
			t.Fatalf("migration 0002 did not add tenants.%s", col)
		}
	}
	var nullable string
	if err := db.QueryRow(`
		SELECT is_nullable
		FROM information_schema.columns
		WHERE table_schema = current_schema()
		  AND table_name = 'tenants'
		  AND column_name = 'updated_at'`).Scan(&nullable); err != nil {
		t.Fatal(err)
	}
	if nullable != "NO" {
		t.Fatalf("tenants.updated_at is_nullable = %q, want NO", nullable)
	}

	var (
		name       sql.NullString
		updatedAt  time.Time
		archivedAt sql.NullTime
	)
	if err := db.QueryRow(`
		SELECT name, updated_at, archived_at
		FROM tenants WHERE id = $1::uuid`, oldGroup.String()).Scan(&name, &updatedAt, &archivedAt); err != nil {
		t.Fatal(err)
	}
	if !name.Valid || name.String != "Group "+oldGroup.String() {
		t.Fatalf("legacy group name = %v, want deterministic fallback", name)
	}
	if !updatedAt.Equal(baseTime) || archivedAt.Valid {
		t.Fatalf("legacy group lifecycle = updated_at %v archived_at %v", updatedAt, archivedAt)
	}

	if err := db.QueryRow(`
		SELECT name, updated_at, archived_at
		FROM tenants WHERE id = $1::uuid`, oldPersonal.String()).Scan(&name, &updatedAt, &archivedAt); err != nil {
		t.Fatal(err)
	}
	if name.Valid || archivedAt.Valid || !updatedAt.Equal(baseTime) {
		t.Fatalf("personal tenant group fields = name %v updated_at %v archived_at %v", name, updatedAt, archivedAt)
	}

	rejected := []struct {
		label string
		query string
		args  []any
	}{
		{"personal name", `UPDATE tenants SET name = 'Personal' WHERE id = $1::uuid`, []any{oldPersonal.String()}},
		{"personal archive", `UPDATE tenants SET archived_at = now() WHERE id = $1::uuid`, []any{oldPersonal.String()}},
		{"group null name", `UPDATE tenants SET name = NULL WHERE id = $1::uuid`, []any{oldGroup.String()}},
		{"group blank name", `UPDATE tenants SET name = '' WHERE id = $1::uuid`, []any{oldGroup.String()}},
		{"group spaces name", `UPDATE tenants SET name = '   ' WHERE id = $1::uuid`, []any{oldGroup.String()}},
		{"group too long name", `UPDATE tenants SET name = repeat('a', 101) WHERE id = $1::uuid`, []any{oldGroup.String()}},
		{"group without name", `INSERT INTO tenants (id, kind, updated_at) VALUES ($1::uuid, 'group', now())`, []any{mustTenantID(t, groupCID).String()}},
	}
	for _, tc := range rejected {
		t.Run(tc.label, func(t *testing.T) {
			_, err := db.ExecContext(ctx, tc.query, tc.args...)
			if err == nil {
				t.Fatalf("%s unexpectedly succeeded", tc.label)
			}
			if got := sqlStateOf(err); got != "23514" {
				t.Fatalf("%s SQLSTATE = %q, want 23514 (%v)", tc.label, got, err)
			}
		})
	}

	// A new personal tenant provisioned after migration 0002 still uses the
	// 0001 columns and remains valid with group fields empty/null.
	newPersonal := mustTenantID(t, newPersonalID)
	seedAccount(t, db, carolUserID, "carol")
	seedPersonal(t, db, newPersonal, carolUserID)
	if err := db.QueryRow(`
		SELECT name, updated_at, archived_at
		FROM tenants WHERE id = $1::uuid`, newPersonal.String()).Scan(&name, &updatedAt, &archivedAt); err != nil {
		t.Fatal(err)
	}
	if name.Valid || archivedAt.Valid || updatedAt.IsZero() {
		t.Fatalf("new personal tenant fields = name %v updated_at %v archived_at %v", name, updatedAt, archivedAt)
	}

	store, err := pgstore.New(db)
	if err != nil {
		t.Fatal(err)
	}
	renamed, err := store.UpdateGroupName(ctx, oldGroup, aliceIdentity, "Legacy renamed", laterTime)
	if err != nil {
		t.Fatalf("rename legacy group: %v", err)
	}
	if renamed.ID != oldGroup || renamed.Name != "Legacy renamed" || !renamed.CreatedAt.Equal(baseTime) {
		t.Fatalf("renamed legacy group = %+v", renamed)
	}
	archived, err := store.ArchiveGroup(ctx, oldGroup, aliceIdentity, lastTime)
	if err != nil {
		t.Fatalf("archive legacy group: %v", err)
	}
	if archived.ArchivedAt == nil || !archived.ArchivedAt.Equal(lastTime) {
		t.Fatalf("archived legacy group = %+v", archived)
	}
}

func TestMigration0002RollbackAndReapply(t *testing.T) {
	db := openDBAt0001(t)
	ctx := context.Background()

	seedAccount(t, db, aliceUserID, "alice")
	oldGroup := mustTenantID(t, groupAID)
	oldPersonal := mustTenantID(t, personalAID)
	seedLegacyTenant(t, db, oldGroup, "group", aliceUserID, baseTime)
	seedLegacyTenant(t, db, oldPersonal, "personal", aliceUserID, baseTime)

	applyMigration(t, db, migration0002Up)
	for _, col := range []string{"name", "updated_at", "archived_at"} {
		if !columnExists(t, db, col) {
			t.Fatalf("migration 0002 did not add tenants.%s", col)
		}
	}

	applyMigration(t, db, migration0002Down)
	for _, col := range []string{"name", "updated_at", "archived_at"} {
		if columnExists(t, db, col) {
			t.Fatalf("rollback left tenants.%s behind", col)
		}
	}
	for _, name := range []string{"tenants_nonzero_id", "tenants_name_kind_check", "tenants_personal_not_archived_check"} {
		if constraintExists(t, db, name) {
			t.Fatalf("rollback left constraint %s behind", name)
		}
	}
	if got := countRows(t, db, "tenants"); got != 2 {
		t.Fatalf("rollback changed existing tenant rows: count = %d, want 2", got)
	}
	if got := countRows(t, db, "memberships"); got != 2 {
		t.Fatalf("rollback changed existing memberships: count = %d, want 2", got)
	}

	applyMigration(t, db, migration0002Up)
	if !columnExists(t, db, "archived_at") {
		t.Fatal("re-applying migration 0002 did not restore tenants.archived_at")
	}

	var (
		name       sql.NullString
		updatedAt  time.Time
		archivedAt sql.NullTime
	)
	if err := db.QueryRow(`
		SELECT name, updated_at, archived_at
		FROM tenants WHERE id = $1::uuid`, oldGroup.String()).Scan(&name, &updatedAt, &archivedAt); err != nil {
		t.Fatal(err)
	}
	if !name.Valid || name.String != "Group "+oldGroup.String() || !updatedAt.Equal(baseTime) || archivedAt.Valid {
		t.Fatalf("re-applied legacy group = name %v updated_at %v archived_at %v", name, updatedAt, archivedAt)
	}
	if err := db.QueryRow(`
		SELECT name, updated_at, archived_at
		FROM tenants WHERE id = $1::uuid`, oldPersonal.String()).Scan(&name, &updatedAt, &archivedAt); err != nil {
		t.Fatal(err)
	}
	if name.Valid || archivedAt.Valid || !updatedAt.Equal(baseTime) {
		t.Fatalf("re-applied personal tenant = name %v updated_at %v archived_at %v", name, updatedAt, archivedAt)
	}

	_, err := db.ExecContext(ctx, `UPDATE tenants SET name = 'Personal' WHERE id = $1::uuid`, oldPersonal.String())
	if err == nil || sqlStateOf(err) != "23514" {
		t.Fatalf("re-applied constraints accepted a personal tenant name: %v", err)
	}
}

func TestMigrationRejectsZeroTenantIDs(t *testing.T) {
	const seed = `WITH team AS (INSERT INTO tenants(id,kind) VALUES ('00000000-0000-0000-0000-000000000000','group') RETURNING id)
 INSERT INTO memberships(tenant_id,user_id,role) SELECT id,$1,'owner' FROM team`
	db := openDBAt0001(t)
	seedAccount(t, db, aliceUserID, "alice")
	seedLegacyTenant(t, db, mustTenantID(t, groupAID), "group", aliceUserID, baseTime)
	if _, err := db.Exec(seed, aliceUserID); err != nil {
		t.Fatal(err)
	}
	up, err := os.ReadFile(migrationPath(migration0002Up))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = conn.ExecContext(t.Context(), string(up))
	_, rollbackErr := conn.ExecContext(t.Context(), "ROLLBACK")
	var pg *pgconn.PgError
	if rollbackErr != nil || !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "tenants_nonzero_id" {
		t.Fatalf("expected nonzero constraint, got %v", err)
	}
	var count int
	if err := conn.QueryRowContext(t.Context(), "SELECT count(*) FROM tenants").Scan(&count); err != nil || count != 2 || columnExists(t, db, "name") {
		t.Fatal("failed upgrade changed legacy schema or rows")
	}
}
func TestNewTenantRejectsZeroID(t *testing.T) {
	db := openDB(t)
	_, err := db.Exec("INSERT INTO tenants(id,kind,name) VALUES ('00000000-0000-0000-0000-000000000000','group','Zero')")
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.ConstraintName != "tenants_nonzero_id" {
		t.Fatalf("unexpected result: %v", err)
	}
}
