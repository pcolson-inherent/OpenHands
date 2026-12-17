package pgstore_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync/groupsynctest"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

const fixtureIssuer = "https://groupsync.pgstore.test/fixture"

// dbFixture implements groupsynctest.Fixture on the real PostgreSQL schema.
// Each tenant gets a synthetic owner account because migration 0001 requires a
// personal tenant's owner and at least one owner membership for a group tenant.
type dbFixture struct {
	store *pgstore.Store
	db    *sql.DB
}

var _ groupsynctest.Fixture = (*dbFixture)(nil)

func newFixture(t *testing.T, db *sql.DB) *dbFixture {
	t.Helper()
	store, err := pgstore.New(db)
	if err != nil {
		t.Fatal(err)
	}
	return &dbFixture{store: store, db: db}
}

func (f *dbFixture) InTx(ctx context.Context, fn func(groupsync.Tx) error) error {
	return f.store.InTx(ctx, fn)
}

func (f *dbFixture) SeedAccount(issuer, subject string, user access.UserID) error {
	if strings.TrimSpace(issuer) == "" || strings.TrimSpace(subject) == "" {
		return errors.New("pgstore fixture: blank issuer or subject")
	}
	rawUser := user.String()
	if _, err := access.ParseUserID(rawUser); err != nil {
		return err
	}
	tx, err := f.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO users (id) VALUES ($1::uuid)`, rawUser); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO external_references (user_id, issuer, subject) VALUES ($1::uuid, $2, $3)`,
		rawUser, issuer, subject); err != nil {
		return err
	}
	return tx.Commit()
}

func (f *dbFixture) SeedTenant(id tenant.ID, kind access.TenantKind) error {
	canonicalID, err := tenant.Parse(id.String())
	if err != nil {
		return err
	}
	if kind != access.KindGroup && kind != access.KindPersonal {
		return errors.New("pgstore fixture: unknown tenant kind")
	}
	ownerID, err := randomUUID()
	if err != nil {
		return err
	}
	tx, err := f.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO users (id) VALUES ($1::uuid)`, ownerID); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO external_references (user_id, issuer, subject) VALUES ($1::uuid, $2, $3)`,
		ownerID, fixtureIssuer, "tenant-owner-"+ownerID); err != nil {
		return err
	}
	switch kind {
	case access.KindGroup:
		name := "Group " + canonicalID.String()
		if _, err := tx.Exec(
			`INSERT INTO tenants (id, kind, name) VALUES ($1::uuid, 'group', $2)`,
			canonicalID.String(), name); err != nil {
			return err
		}
	case access.KindPersonal:
		if _, err := tx.Exec(
			`INSERT INTO tenants (id, kind, personal_owner_user_id) VALUES ($1::uuid, 'personal', $2::uuid)`,
			canonicalID.String(), ownerID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(
		`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')`,
		canonicalID.String(), ownerID); err != nil {
		return err
	}
	return tx.Commit()
}

func (f *dbFixture) SeedManual(m groupsync.Membership) error {
	if m.Source != groupsync.SourceManual {
		return errors.New("pgstore fixture: SeedManual requires source manual")
	}
	switch m.Role {
	case access.RoleOwner, access.RoleAdmin, access.RoleMember, access.RoleReader:
	default:
		return errors.New("pgstore fixture: unknown manual role")
	}
	rawTenant, err := tenant.Parse(m.TenantID.String())
	if err != nil {
		return err
	}
	rawUser, err := access.ParseUserID(m.UserID.String())
	if err != nil {
		return err
	}
	_, err = f.db.Exec(
		`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, $3)`,
		rawTenant.String(), rawUser.String(), string(m.Role))
	return err
}
