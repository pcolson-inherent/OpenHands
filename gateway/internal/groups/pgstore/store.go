// Package pgstore implements groups.Storage on the PostgreSQL schema produced
// by migrations 0001 (identity and tenancy) and 0002 (group lifecycle columns).
//
// It uses only database/sql; the caller opens the *sql.DB (pgx v5.13.0 through
// github.com/jackc/pgx/v5/stdlib in the gateway module) and owns its pool and
// lifetime. The production code carries no driver dependency.
//
// Permissions and lifecycle transitions are checked inside the same
// transaction that writes, under row locks on the group tenant and the actor's
// membership. A concurrent role change or archive cannot slip between the
// check and the write. Expected domain outcomes are returned as the package
// sentinels; unknown/outage errors are left for the service to collapse into
// groups.ErrUnavailable, so PostgreSQL details never reach clients.
//
// # Membership sources
//
// By default the store honors manual memberships only (the memberships table)
// and does not need migration 0011. WithEffectiveMemberships switches every
// read and authorization decision to the effective_memberships view of
// migration 0011 (issue #11): manual rows plus non-expired synchronized rows,
// strongest role wins, never a synchronized owner. Archiving stays reserved to
// the manual owner membership. See README.md in this directory.
package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/groups"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Store is a groups.Storage backed by PostgreSQL.
type Store struct {
	db        *sql.DB
	effective bool
}

var _ groups.Storage = (*Store)(nil)

// Option configures a Store.
type Option func(*Store)

// WithEffectiveMemberships makes the store resolve roles through the
// effective_memberships view of migration 0011, so that listing, consultation
// and rename honor synchronized (OIDC group) roles, revocations and expiry.
// Migration 0011 must be applied; without it every operation fails with an
// outage error (never a permissive result). Archiving still requires a manual
// owner membership.
//
// Without this option the store reads manual memberships only and ignores
// synchronized rows, whether or not 0011 is installed.
func WithEffectiveMemberships() Option {
	return func(s *Store) { s.effective = true }
}

// New returns a Store using db. Migrations 0001 and 0002 must already be
// applied, plus 0011 when WithEffectiveMemberships is given.
func New(db *sql.DB, opts ...Option) (*Store, error) {
	if db == nil {
		return nil, errors.New("pgstore: nil database")
	}
	s := &Store{db: db}
	for _, opt := range opts {
		if opt == nil {
			return nil, errors.New("pgstore: nil option")
		}
		opt(s)
	}
	return s, nil
}

// membershipSource names the relation that answers "what role does this user
// hold in this tenant". Both relations expose (tenant_id, user_id, role). The
// value is a compile-time constant, never caller input.
func (s *Store) membershipSource() string {
	if s.effective {
		return "effective_memberships"
	}
	return "memberships"
}

// CreateGroupWithOwner implements groups.Storage. The group tenant and its
// initial owner membership are inserted in one transaction: if either insert or
// the commit fails, neither row survives. An unprovisioned owner identity is
// refused with ErrForbidden before anything is written. A duplicate group id
// fails closed with an error classified as unavailable by the service.
func (s *Store) CreateGroupWithOwner(ctx context.Context, group groups.Group, owner groups.Identity, ownerRole groups.Role) (groups.Group, error) {
	if group.Kind != groups.KindGroup {
		return groups.Group{}, groups.ErrInvalidTenant
	}
	if err := validateGroupID(group.ID); err != nil {
		return groups.Group{}, err
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return groups.Group{}, err
	}
	defer func() { _ = tx.Rollback() }()

	ownerID, found, err := resolveUserID(ctx, tx, owner)
	if err != nil {
		return groups.Group{}, err
	}
	if !found {
		return groups.Group{}, groups.ErrForbidden
	}

	createdAt := group.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := group.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}

	created, err := scanGroup(tx.QueryRowContext(ctx, `
		INSERT INTO tenants (id, kind, name, created_at, updated_at, archived_at)
		VALUES ($1::uuid, 'group', $2, $3, $4, NULL)
		RETURNING id::text, kind, name, created_at, updated_at, archived_at`,
		group.ID.String(), group.Name, createdAt, updatedAt))
	if err != nil {
		return groups.Group{}, err
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO memberships (tenant_id, user_id, role)
		VALUES ($1::uuid, $2::uuid, $3)`,
		group.ID.String(), ownerID, string(ownerRole)); err != nil {
		return groups.Group{}, err
	}

	if err := tx.Commit(); err != nil {
		return groups.Group{}, err
	}
	return created, nil
}

// GetGroupForMember implements groups.Storage. Unknown groups, personal
// tenants and non-members are all ErrNotFound, so their existence is never
// disclosed.
func (s *Store) GetGroupForMember(ctx context.Context, groupID tenant.ID, member groups.Identity) (groups.Group, groups.Role, error) {
	if err := validateGroupID(groupID); err != nil {
		return groups.Group{}, "", err
	}
	// One statement, so tenant, role and expiry come from a single snapshot.
	group, role, err := scanGroupAndRole(s.db.QueryRowContext(ctx, `
		SELECT t.id::text, t.kind, t.name, t.created_at, t.updated_at, t.archived_at, m.role
		FROM tenants t
		JOIN `+s.membershipSource()+` m ON m.tenant_id = t.id
		JOIN external_references r ON r.user_id = m.user_id
		WHERE t.id = $1::uuid
		  AND t.kind = 'group'
		  AND r.issuer = $2
		  AND r.subject = $3`,
		groupID.String(), member.Issuer, member.Subject))
	if errors.Is(err, sql.ErrNoRows) {
		return groups.Group{}, "", groups.ErrNotFound
	}
	if err != nil {
		return groups.Group{}, "", err
	}
	return group, role, nil
}

// A writer outside the gateway may lock a membership first. The deferred
// owner check then needs the tenant row, opposite to the gateway lock order.
// Only retry transactions PostgreSQL explicitly aborted as deadlock victims.
// Each attempt reloads the actor's current role and the archive flag.
func retryDeadlock(ctx context.Context, write func() (groups.Group, error)) (groups.Group, error) {
	for attempt := 0; ; attempt++ {
		group, err := write()
		var state interface{ SQLState() string }
		if err == nil || attempt >= 2 || ctx.Err() != nil || !errors.As(err, &state) || state.SQLState() != "40P01" {
			return group, err
		}
	}
}

// UpdateGroupName implements groups.Storage. The membership right (owner or
// admin) and active lifecycle predicate are checked under row locks in the
// same transaction as the update.
func (s *Store) UpdateGroupName(ctx context.Context, groupID tenant.ID, actor groups.Identity, name string, updatedAt time.Time) (groups.Group, error) {
	return retryDeadlock(ctx, func() (groups.Group, error) {
		return s.updateGroupName(ctx, groupID, actor, name, updatedAt)
	})
}

func (s *Store) updateGroupName(ctx context.Context, groupID tenant.ID, actor groups.Identity, name string, updatedAt time.Time) (groups.Group, error) {
	if err := validateGroupID(groupID); err != nil {
		return groups.Group{}, err
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return groups.Group{}, err
	}
	defer func() { _ = tx.Rollback() }()

	userID, found, err := resolveUserID(ctx, tx, actor)
	if err != nil {
		return groups.Group{}, err
	}
	if !found {
		return groups.Group{}, groups.ErrNotFound
	}

	group, err := lockGroup(ctx, tx, groupID)
	if err != nil {
		return groups.Group{}, err
	}
	roles, err := s.lockActorRoles(ctx, tx, groupID, userID)
	if err != nil {
		return groups.Group{}, err
	}
	if !roles.effective.CanRenameGroup() {
		return groups.Group{}, groups.ErrForbidden
	}
	if group.Archived() {
		return groups.Group{}, groups.ErrArchived
	}

	updatedAt = normalizeTransitionTime(updatedAt)
	updated, err := scanGroup(tx.QueryRowContext(ctx, `
		UPDATE tenants
		SET name = $2, updated_at = $3
		WHERE id = $1::uuid AND kind = 'group' AND archived_at IS NULL
		RETURNING id::text, kind, name, created_at, updated_at, archived_at`,
		groupID.String(), name, updatedAt))
	if errors.Is(err, sql.ErrNoRows) {
		return groups.Group{}, groups.ErrArchived
	}
	if err != nil {
		return groups.Group{}, err
	}

	if err := tx.Commit(); err != nil {
		return groups.Group{}, err
	}
	return updated, nil
}

// ArchiveGroup implements groups.Storage. Only an owner membership may archive
// (administrators are refused with ErrForbidden). The check and the write run
// in one transaction under row locks; an owner repeating the operation gets the
// already archived group back without a write.
func (s *Store) ArchiveGroup(ctx context.Context, groupID tenant.ID, actor groups.Identity, archivedAt time.Time) (groups.Group, error) {
	return retryDeadlock(ctx, func() (groups.Group, error) {
		return s.archiveGroup(ctx, groupID, actor, archivedAt)
	})
}

func (s *Store) archiveGroup(ctx context.Context, groupID tenant.ID, actor groups.Identity, archivedAt time.Time) (groups.Group, error) {
	if err := validateGroupID(groupID); err != nil {
		return groups.Group{}, err
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return groups.Group{}, err
	}
	defer func() { _ = tx.Rollback() }()

	userID, found, err := resolveUserID(ctx, tx, actor)
	if err != nil {
		return groups.Group{}, err
	}
	if !found {
		return groups.Group{}, groups.ErrNotFound
	}

	group, err := lockGroup(ctx, tx, groupID)
	if err != nil {
		return groups.Group{}, err
	}
	roles, err := s.lockActorRoles(ctx, tx, groupID, userID)
	if err != nil {
		return groups.Group{}, err
	}
	// Archiving is reserved to the manual owner: a synchronized role, however
	// strong, never archives.
	if !roles.manual.CanArchiveGroup() {
		return groups.Group{}, groups.ErrForbidden
	}
	if group.Archived() {
		return group, nil
	}

	archivedAt = normalizeTransitionTime(archivedAt)
	archived, err := scanGroup(tx.QueryRowContext(ctx, `
		UPDATE tenants
		SET archived_at = $2, updated_at = $2
		WHERE id = $1::uuid AND kind = 'group' AND archived_at IS NULL
		RETURNING id::text, kind, name, created_at, updated_at, archived_at`,
		groupID.String(), archivedAt))
	if errors.Is(err, sql.ErrNoRows) {
		return groups.Group{}, groups.ErrArchived
	}
	if err != nil {
		return groups.Group{}, err
	}

	if err := tx.Commit(); err != nil {
		return groups.Group{}, err
	}
	return archived, nil
}

// ListGroupsForMember implements groups.Storage. Only group tenants the caller
// belongs to are returned, including archived groups; personal tenants are
// never returned.
func (s *Store) ListGroupsForMember(ctx context.Context, member groups.Identity) ([]groups.GroupMembership, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT t.id::text, t.kind, t.name, t.created_at, t.updated_at, t.archived_at, m.role
		FROM `+s.membershipSource()+` m
		JOIN tenants t ON t.id = m.tenant_id
		JOIN external_references r ON r.user_id = m.user_id
		WHERE r.issuer = $1
		  AND r.subject = $2
		  AND t.kind = 'group'
		ORDER BY t.created_at ASC, t.id ASC`,
		member.Issuer, member.Subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]groups.GroupMembership, 0)
	for rows.Next() {
		group, role, err := scanGroupAndRole(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, groups.GroupMembership{Group: group, Role: role})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func resolveUserID(ctx context.Context, q rowQuerier, identity groups.Identity) (string, bool, error) {
	var userID string
	err := q.QueryRowContext(ctx, `
		SELECT user_id::text
		FROM external_references
		WHERE issuer = $1 AND subject = $2`,
		identity.Issuer, identity.Subject).Scan(&userID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", false, nil
	case err != nil:
		return "", false, err
	}
	return userID, true, nil
}

func lockGroup(ctx context.Context, tx *sql.Tx, groupID tenant.ID) (groups.Group, error) {
	group, err := scanGroup(tx.QueryRowContext(ctx, `
		SELECT id::text, kind, name, created_at, updated_at, archived_at
		FROM tenants
		WHERE id = $1::uuid AND kind = 'group'
		FOR UPDATE`,
		groupID.String()))
	if errors.Is(err, sql.ErrNoRows) {
		return groups.Group{}, groups.ErrNotFound
	}
	return group, err
}

// actorRoles are the roles an actor holds in a group tenant. manual is the
// role of the manual membership row ("" when none); effective is the role
// access decisions use. Without WithEffectiveMemberships they are equal.
type actorRoles struct {
	manual    groups.Role
	effective groups.Role
}

// lockActorRoles resolves the actor's roles while the caller already holds the
// group tenant row FOR UPDATE.
//
// The manual membership row is locked FOR UPDATE exactly as before, so a
// concurrent manual role change still serializes with the decision. Synchronized
// rows are not row-locked: every write to synced_memberships first takes the
// tenant row FOR NO KEY UPDATE (migration 0011 trigger), which conflicts with
// the tenant lock held here. A synchronized change therefore either committed
// before this transaction got the tenant lock (and is visible to the effective
// read below, which runs as a fresh statement) or waits until this transaction
// ends. Not locking those rows also avoids inverting the writer's
// synced-row-then-tenant order. Expiry is evaluated by the view with
// statement_timestamp().
func (s *Store) lockActorRoles(ctx context.Context, tx *sql.Tx, groupID tenant.ID, userID string) (actorRoles, error) {
	var roles actorRoles

	var manual string
	err := tx.QueryRowContext(ctx, `
		SELECT role
		FROM memberships
		WHERE tenant_id = $1::uuid AND user_id = $2::uuid
		FOR UPDATE`,
		groupID.String(), userID).Scan(&manual)
	switch {
	case err == nil:
		roles.manual = groups.Role(manual)
	case !errors.Is(err, sql.ErrNoRows):
		return actorRoles{}, err
	}

	if !s.effective {
		if roles.manual == "" {
			return actorRoles{}, groups.ErrNotFound
		}
		roles.effective = roles.manual
		return roles, nil
	}

	var effective string
	err = tx.QueryRowContext(ctx, `
		SELECT role
		FROM effective_memberships
		WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		groupID.String(), userID).Scan(&effective)
	if errors.Is(err, sql.ErrNoRows) {
		return actorRoles{}, groups.ErrNotFound
	}
	if err != nil {
		return actorRoles{}, err
	}
	roles.effective = groups.Role(effective)
	return roles, nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanGroup(s scanner) (groups.Group, error) {
	var (
		idRaw, kindRaw, name string
		createdAt, updatedAt time.Time
		archivedAt           sql.NullTime
	)
	if err := s.Scan(&idRaw, &kindRaw, &name, &createdAt, &updatedAt, &archivedAt); err != nil {
		return groups.Group{}, err
	}
	return buildGroup(idRaw, kindRaw, name, createdAt, updatedAt, archivedAt)
}

func scanGroupAndRole(s scanner) (groups.Group, groups.Role, error) {
	var (
		idRaw, kindRaw, name, roleRaw string
		createdAt, updatedAt          time.Time
		archivedAt                    sql.NullTime
	)
	if err := s.Scan(&idRaw, &kindRaw, &name, &createdAt, &updatedAt, &archivedAt, &roleRaw); err != nil {
		return groups.Group{}, "", err
	}
	group, err := buildGroup(idRaw, kindRaw, name, createdAt, updatedAt, archivedAt)
	if err != nil {
		return groups.Group{}, "", err
	}
	return group, groups.Role(roleRaw), nil
}

func buildGroup(idRaw, kindRaw, name string, createdAt, updatedAt time.Time, archivedAt sql.NullTime) (groups.Group, error) {
	id, err := tenant.Parse(idRaw)
	if err != nil {
		return groups.Group{}, fmt.Errorf("pgstore: stored tenant id is invalid: %w", err)
	}
	group := groups.Group{
		ID:        id,
		Kind:      groups.TenantKind(kindRaw),
		Name:      name,
		CreatedAt: createdAt.UTC(),
		UpdatedAt: updatedAt.UTC(),
	}
	if archivedAt.Valid {
		at := archivedAt.Time.UTC()
		group.ArchivedAt = &at
	}
	return group, nil
}

func validateGroupID(id tenant.ID) error {
	if _, err := tenant.Parse(id.String()); err != nil {
		return groups.ErrInvalidTenant
	}
	return nil
}

func normalizeTransitionTime(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t.UTC()
}
