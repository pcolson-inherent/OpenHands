package memberships

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Source says where a role comes from.
type Source string

// The two provenances of a membership.
const (
	// SourceManual is a membership row managed by owners and admins.
	SourceManual Source = "manual"
	// SourceSynced is an active membership derived from the identity provider
	// groups (issue #11).
	SourceSynced Source = "synced"
)

// MemberInfo is one member as listed to an owner or an admin.
//
// UserID is the opaque gateway account identifier (users.id), the one the other
// routes take: it is not the OIDC subject and says nothing about the person.
// Nothing else identifies the account: no subject, issuer, email, name or
// expiry is read.
type MemberInfo struct {
	UserID access.UserID
	// Role is the effective role: the strongest of the two below.
	Role access.Role
	// ManualRole is the role of the manual row, "" when there is none.
	ManualRole access.Role
	// SyncedRole is the role of the active synchronized row, "" when there is
	// none or it expired. Always "" without GroupSync.
	SyncedRole access.Role
	// Current is true for the account that made the request.
	Current bool
}

// Sources lists where the role comes from: manual first, then synced.
func (m MemberInfo) Sources() []Source {
	var out []Source
	if m.ManualRole != "" {
		out = append(out, SourceManual)
	}
	if m.SyncedRole != "" {
		out = append(out, SourceSynced)
	}
	return out
}

// List returns the members of a group to an owner or an admin (access.Decide,
// membership.list), strongest effective role first, then by account id.
//
// It is a consistent read: one read-only REPEATABLE READ transaction, no row
// lock (a listing must not queue behind, or hold up, membership changes). The
// answer to a refusal is the same for a tenant that does not exist, a tenant of
// which the caller is not a member, a personal tenant, an archived group and a
// caller whose effective role is member or reader: an access.Decide refusal
// (DeniedError, ErrForbidden). Refusals of an existing tenant are traced by the
// journal like those of the mutations; a successful read is not.
func (s *Service) List(ctx context.Context, actor access.UserID, t tenant.ID) ([]MemberInfo, error) {
	if !s.groups {
		return nil, &DeniedError{Reason: ReasonGroupsDisabled}
	}
	o := op{action: access.ActionMembershipList, actor: actor, tenant: t}
	if s.journal != nil {
		o.corr = correlationFor(ctx)
	}
	var err error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		var out []MemberInfo
		if out, err = s.listOnce(ctx, o); !errors.Is(err, errRetry) {
			return out, err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, unavailable(err)
}

func (s *Service) listOnce(ctx context.Context, o op) ([]MemberInfo, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, classify(err)
	}
	defer func() { _ = tx.Rollback() }()

	var refused *JournalEntry
	out, err := s.listIn(ctx, tx, o, &refused)
	if err != nil {
		if refused != nil {
			_ = tx.Rollback()
			s.recordDenied(ctx, *refused)
		}
		return nil, classify(err)
	}
	if err := tx.Commit(); err != nil {
		return nil, classify(err)
	}
	return out, nil
}

func (s *Service) listIn(ctx context.Context, tx *sql.Tx, o op, refused **JournalEntry) ([]MemberInfo, error) {
	rec, found, err := readTenant(ctx, tx, o.tenant, false)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, &DeniedError{Reason: access.ReasonNotMember}
	}
	archived, err := s.archive.Archived(ctx, tx, o.tenant)
	if err != nil {
		return nil, unavailable(err)
	}
	rec.Archived = archived

	var f facts
	if f.actorHeld, err = s.loadStanding(ctx, tx, o.tenant, o.actor, false); err != nil {
		return nil, err
	}
	if f.actorHeld.effective != "" {
		f.actor = &access.Membership{TenantID: o.tenant, UserID: o.actor, Role: f.actorHeld.effective}
	}
	d := access.Decide(access.Request{
		Actor:           o.actor,
		Action:          o.action,
		Tenant:          rec,
		RequestedTenant: o.tenant,
		Membership:      f.actor,
	})
	if !d.Allowed {
		if d.Reason == access.ReasonKagentUnavailable {
			return nil, unavailable(errors.New("memberships: unexpected kagent dependency"))
		}
		s.noteRefusal(refused, o, f, d.Reason)
		return nil, &DeniedError{Reason: d.Reason}
	}
	return s.readMembers(ctx, tx, o)
}

// The two queries select nothing but the account id and the roles. The order is
// the strongest effective role, then the account id: stable between calls.
const (
	listManualSQL = `
SELECT user_id::text, role, role, NULL::text
  FROM memberships
 WHERE tenant_id = $1::uuid
 ORDER BY CASE role WHEN 'owner' THEN 4 WHEN 'admin' THEN 3 WHEN 'member' THEN 2 ELSE 1 END DESC, user_id::text`

	listEffectiveSQL = `
SELECT e.user_id::text, e.role, m.role, s.role
  FROM effective_memberships e
  LEFT JOIN memberships m
         ON m.tenant_id = e.tenant_id AND m.user_id = e.user_id
  LEFT JOIN synced_memberships s
         ON s.tenant_id = e.tenant_id AND s.user_id = e.user_id
        AND s.role IN ('admin', 'member', 'reader') AND s.expires_at > statement_timestamp()
 WHERE e.tenant_id = $1::uuid
 ORDER BY CASE e.role WHEN 'owner' THEN 4 WHEN 'admin' THEN 3 WHEN 'member' THEN 2 ELSE 1 END DESC, e.user_id::text`
)

func (s *Service) readMembers(ctx context.Context, tx *sql.Tx, o op) ([]MemberInfo, error) {
	q := listManualSQL
	if s.groupSync {
		q = listEffectiveSQL
	}
	rows, err := tx.QueryContext(ctx, q, o.tenant.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MemberInfo{}
	for rows.Next() {
		var id, role string
		var manual, synced sql.NullString
		if err := rows.Scan(&id, &role, &manual, &synced); err != nil {
			return nil, err
		}
		u, err := access.ParseUserID(id)
		if err != nil {
			return nil, err
		}
		m := MemberInfo{UserID: u, Role: knownRole(access.Role(role)), Current: u == o.actor}
		if manual.Valid {
			m.ManualRole = knownRole(access.Role(manual.String))
		}
		if synced.Valid {
			m.SyncedRole = knownRole(access.Role(synced.String))
		}
		if m.Role == "" || (manual.Valid && m.ManualRole == "") || (synced.Valid && m.SyncedRole == "") {
			return nil, errors.New("memberships: unknown role in a membership row")
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
