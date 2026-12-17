package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
)

// Only a fresh verified OIDC callback may extend synchronized access.
// Browser activity and session cookie rotation never renew a grant.
type syncBeforeSession struct {
	engine *groupsync.Engine
	next   oidc.SessionCreator
}

func (s syncBeforeSession) CreateSession(ctx context.Context, w http.ResponseWriter, r *http.Request, login oidc.Login) error {
	id := login.Identity
	if _, err := s.engine.Reconcile(ctx, groupsync.VerifiedClaims{Issuer: id.Issuer, Subject: id.Subject, Groups: id.Groups}); err != nil {
		return errors.New("group synchronization failed")
	}
	return s.next.CreateSession(ctx, w, r, login)
}

func withGroupSync(ctx context.Context, db *sql.DB, table *groupsync.MappingTable, next oidc.SessionCreator) (oidc.SessionCreator, error) {
	if table == nil {
		return next, nil
	}
	var ready bool
	if err := db.QueryRowContext(ctx, `SELECT has_table_privilege('synced_memberships','SELECT')
 AND has_table_privilege('synced_memberships','INSERT') AND has_table_privilege('synced_memberships','DELETE')
 AND has_table_privilege('effective_memberships','SELECT')
 AND has_column_privilege('users','id','SELECT') AND has_any_column_privilege('users','UPDATE')
 AND has_column_privilege('tenants','lock_version','UPDATE')`).Scan(&ready); err != nil || !ready {
		return nil, errors.New("group synchronization requires migration 0011 and database privileges")
	}
	store, err := pgstore.New(db)
	if err != nil {
		return nil, err
	}
	engine, err := groupsync.NewEngine(store, table, groupsync.Options{})
	if err != nil {
		return nil, err
	}
	return syncBeforeSession{engine: engine, next: next}, nil
}
