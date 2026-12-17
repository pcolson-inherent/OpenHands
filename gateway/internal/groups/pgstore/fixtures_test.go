package pgstore_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/groups"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

const testIssuer = "https://idp.example.test/realms/canvas"

const (
	aliceUserID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	bobUserID   = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	carolUserID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	daveUserID  = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	eveUserID   = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
)

const (
	groupAID      = "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	groupBID      = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	groupCID      = "7c1d2e3f-4a5b-4c6d-8e7f-8091a2b3c4d5"
	personalAID   = "11111111-2222-4333-8444-555555555555"
	personalBID   = "22222222-3333-4444-8555-666666666666"
	newPersonalID = "33333333-4444-4555-8666-777777777777"
)

var (
	aliceIdentity = groups.Identity{Issuer: testIssuer, Subject: "alice"}
	bobIdentity   = groups.Identity{Issuer: testIssuer, Subject: "bob"}
	carolIdentity = groups.Identity{Issuer: testIssuer, Subject: "carol"}
	daveIdentity  = groups.Identity{Issuer: testIssuer, Subject: "dave"}
	eveIdentity   = groups.Identity{Issuer: testIssuer, Subject: "eve"}
	ghostIdentity = groups.Identity{Issuer: testIssuer, Subject: "ghost"}
)

var (
	baseTime  = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	laterTime = baseTime.Add(time.Hour)
	lastTime  = baseTime.Add(2 * time.Hour)
)

func mustTenantID(t *testing.T, raw string) tenant.ID {
	t.Helper()
	id, err := tenant.Parse(raw)
	if err != nil {
		t.Fatalf("tenant.Parse(%q): %v", raw, err)
	}
	return id
}

func seedAccount(t *testing.T, db *sql.DB, userID, subject string) {
	t.Helper()
	seedAccountWithIdentity(t, db, userID, testIssuer, subject)
}

func seedAccountWithIdentity(t *testing.T, db *sql.DB, userID, issuer, subject string) {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO users (id) VALUES ($1::uuid)`, userID); err != nil {
		t.Fatalf("seed user %s: %v", userID, err)
	}
	if _, err := tx.Exec(`INSERT INTO external_references (user_id, issuer, subject) VALUES ($1::uuid, $2, $3)`, userID, issuer, subject); err != nil {
		t.Fatalf("seed external reference %s: %v", subject, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("seed account %s: %v", subject, err)
	}
}

func seedGroup(t *testing.T, db *sql.DB, id tenant.ID, name string, created, updated time.Time, archivedAt *time.Time, members map[string]string) {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()

	var archived any
	if archivedAt != nil {
		archived = archivedAt.UTC()
	}
	if _, err := tx.Exec(`
		INSERT INTO tenants (id, kind, name, created_at, updated_at, archived_at)
		VALUES ($1::uuid, 'group', $2, $3, $4, $5)`,
		id.String(), name, created.UTC(), updated.UTC(), archived); err != nil {
		t.Fatalf("seed group %s: %v", id, err)
	}
	for userID, role := range members {
		if _, err := tx.Exec(`
			INSERT INTO memberships (tenant_id, user_id, role)
			VALUES ($1::uuid, $2::uuid, $3)`, id.String(), userID, role); err != nil {
			t.Fatalf("seed membership %s/%s: %v", id, userID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit seeded group %s: %v", id, err)
	}
}

func seedPersonal(t *testing.T, db *sql.DB, id tenant.ID, ownerUserID string) {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`
		INSERT INTO tenants (id, kind, personal_owner_user_id)
		VALUES ($1::uuid, 'personal', $2::uuid)`,
		id.String(), ownerUserID); err != nil {
		t.Fatalf("seed personal tenant %s: %v", id, err)
	}
	if _, err := tx.Exec(`
		INSERT INTO memberships (tenant_id, user_id, role)
		VALUES ($1::uuid, $2::uuid, 'owner')`,
		id.String(), ownerUserID); err != nil {
		t.Fatalf("seed personal membership %s: %v", id, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit personal tenant %s: %v", id, err)
	}
}

func addMembership(t *testing.T, db *sql.DB, groupID tenant.ID, userID, role string) {
	t.Helper()
	if _, err := db.Exec(`
		INSERT INTO memberships (tenant_id, user_id, role)
		VALUES ($1::uuid, $2::uuid, $3)`, groupID.String(), userID, role); err != nil {
		t.Fatalf("add membership %s/%s: %v", groupID, userID, err)
	}
}

func countRows(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func countWhere(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("count query %q: %v", query, err)
	}
	return n
}

// seedSynced inserts a synchronized membership expiring at expiresAt.
func seedSynced(t *testing.T, db *sql.DB, groupID tenant.ID, userID, role string, expiresAt time.Time) {
	t.Helper()
	if _, err := db.Exec(`
		INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
		VALUES ($1::uuid, $2::uuid, $3, $4)`,
		groupID.String(), userID, role, expiresAt.UTC()); err != nil {
		t.Fatalf("seed synced membership %s/%s: %v", groupID, userID, err)
	}
}
