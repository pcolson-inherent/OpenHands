package memberships

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Synchronized memberships (issue #11, migration 0011), behind GroupSync.
//
// Migration 0011 keeps synchronized rows in synced_memberships, next to the
// manual rows of memberships, and exposes the strongest active role of an
// account through the view effective_memberships (tenant_id, user_id, role).
// With WithGroupSync the service uses them as follows.
//
//   - The role that counts is the effective one: access.Decide receives the
//     effective role of the actor and of the target, so a synchronized admin
//     acts as an admin and a peer admin cannot be demoted whatever its manual
//     row says. Ownership is only ever manual (the view never returns a
//     synchronized owner).
//   - Manual operations only ever write the manual row. They never insert,
//     update or delete a synchronized row.
//   - An active synchronized membership is protected: no manual change,
//     removal, departure, ownership transfer or elevation may go through it
//     (ErrSyncedMembership). A distinct manual right of the same account stays
//     manageable, within the limit that a manual change cannot raise the
//     effective role of an account that is synchronized.
//
// "Active" is the definition of the view: expires_at > statement_timestamp() (strict), on the
// database clock of the transaction. An expired row protects nothing and is
// not listed.
//
// Serialization with the reconciliation of the grants is the one of the tenant
// row lock: the synchronized rows are read under the lock the service already
// holds and are not locked again.

// WithGroupSync makes the service honour synchronized memberships. It needs
// migration 0011 (see CheckGroupSync). Without it the service looks at the
// manual memberships only, exactly as in issue #10, and does not need the
// migration.
func WithGroupSync() ServiceOption {
	return func(s *Service) error {
		s.groupSync = true
		return nil
	}
}

// standing is what an account holds in one group: its manual role, its active
// synchronized role and the effective one. Each is "" when it does not apply.
type standing struct {
	manual, synced, effective access.Role
}

func roleRank(r access.Role) int {
	switch r {
	case access.RoleOwner:
		return 4
	case access.RoleAdmin:
		return 3
	case access.RoleMember:
		return 2
	case access.RoleReader:
		return 1
	}
	return 0
}

func stronger(a, b access.Role) access.Role {
	if roleRank(b) > roleRank(a) {
		return b
	}
	return a
}

// loadStanding reads, in tx, what u holds in t, locking the manual row when
// lock is set. Without GroupSync the effective role is the manual one.
func (s *Service) loadStanding(ctx context.Context, tx *sql.Tx, t tenant.ID, u access.UserID, lock bool) (standing, error) {
	var st standing
	m, err := loadMembership(ctx, tx, t, u, lock)
	if err != nil {
		return standing{}, err
	}
	if m != nil {
		st.manual = m.Role
	}
	st.effective = st.manual
	if !s.groupSync {
		return st, nil
	}

	if st.synced, err = activeSyncedRole(ctx, tx, t, u); err != nil {
		return standing{}, err
	}
	var eff sql.NullString
	err = tx.QueryRowContext(ctx,
		`SELECT role FROM effective_memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		t.String(), u.String()).Scan(&eff)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return standing{}, err
	default:
		st.effective = access.Role(eff.String)
	}
	// The view must agree with the rows it is built from. A disagreement (a
	// changed view, a stray role) fails closed rather than deciding on it.
	if want := stronger(st.manual, st.synced); st.effective != want {
		return standing{}, errors.New("memberships: effective_memberships disagrees with the membership rows")
	}
	return st, nil
}

// activeSyncedRole returns the active synchronized role of u in t, or "".
func activeSyncedRole(ctx context.Context, tx *sql.Tx, t tenant.ID, u access.UserID) (access.Role, error) {
	var role string
	err := tx.QueryRowContext(ctx,
		`SELECT role FROM synced_memberships
		  WHERE tenant_id = $1::uuid AND user_id = $2::uuid
		    AND role IN ('admin', 'member', 'reader') AND expires_at > statement_timestamp()`,
		t.String(), u.String()).Scan(&role)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", nil
	case err != nil:
		return "", err
	}
	return access.Role(role), nil
}

// guardSynced runs after access.Decide allowed the operation and before it
// writes. It refuses what would reach an active synchronized membership
// through a manual operation.
func (s *Service) guardSynced(o op, f facts) error {
	if !s.groupSync {
		return nil
	}
	switch o.action {
	case access.ActionMembershipChangeRole:
		t := f.targetHeld
		if t.synced == "" {
			return nil
		}
		// Only a distinct manual row can move, and not above what the account
		// already is: a manual change must not elevate a synchronized member.
		if t.manual == "" || roleRank(stronger(o.newRole, t.synced)) > roleRank(t.effective) {
			return ErrSyncedMembership
		}
	case access.ActionMembershipRemove:
		if t := f.targetHeld; t.synced != "" && t.manual == "" {
			return ErrSyncedMembership
		}
	case access.ActionMembershipLeave:
		if a := f.actorHeld; a.synced != "" && a.manual == "" {
			return ErrSyncedMembership
		}
	case access.ActionOwnershipTransfer:
		// Ownership is manual: it cannot be handed to an account whose
		// membership is also synchronized.
		if f.targetHeld.synced != "" {
			return ErrSyncedMembership
		}
	}
	return nil
}

// groupSyncReadyQuery is true when the view and the table of migration 0011
// exist in public and the current role may read them. has_table_privilege
// raises for a missing relation, hence the guard.
const groupSyncReadyQuery = `
SELECT CASE WHEN to_regclass('public.effective_memberships') IS NULL
              OR to_regclass('public.synced_memberships') IS NULL THEN false
            ELSE has_table_privilege(current_user, 'public.effective_memberships', 'SELECT')
             AND has_table_privilege(current_user, 'public.synced_memberships', 'SELECT') END`

// CheckGroupSync reports whether migration 0011 is applied on db and readable
// by its role. NewPostgresHandler calls it when Config.GroupSync is set, so a
// mount asked to honour synchronized memberships never starts without them.
func CheckGroupSync(ctx context.Context, db DBTX) error {
	var ok bool
	if err := db.QueryRowContext(ctx, groupSyncReadyQuery).Scan(&ok); err != nil {
		return errors.New("memberships: group synchronization could not be checked")
	}
	if !ok {
		return errors.New("memberships: group synchronization needs migration 0011 (effective_memberships, synced_memberships) readable by the gateway role")
	}
	return nil
}
