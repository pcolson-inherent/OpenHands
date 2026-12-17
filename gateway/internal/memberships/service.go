package memberships

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// maxAttempts bounds the re-runs of a transaction that lost a conflict
// (serialization failure, deadlock).
const maxAttempts = 3

// Member is a membership row.
type Member struct {
	TenantID tenant.ID
	UserID   access.UserID
	Role     access.Role
}

// Service applies membership changes in PostgreSQL, one transaction per call.
//
// Every operation follows the same steps, in one transaction at READ
// COMMITTED:
//
//  1. lock the tenant row (FOR NO KEY UPDATE). Membership operations of one
//     tenant therefore run one after the other: the facts read next cannot be
//     changed by another operation until this one ends, which is what keeps
//     "at least one owner" true under concurrency. Other tenants are not
//     affected.
//  2. ask the ArchiveGuard whether the group is archived (fail closed).
//  3. load the actor membership and the target membership, with row locks.
//  4. call access.Decide with those server-side facts: the actor is the
//     account the caller authenticated, never a request field.
//  5. write, guarding the last owner again, and commit. The deferred triggers
//     of migration 0001 re-check the owner and personal tenant invariants at
//     commit; a violation there rolls everything back as ErrConflict.
//
// Journal (optional, WithJournal): an allowed mutation writes its entry in step
// 5, through the same transaction, before the commit: if the entry cannot be
// written nothing changes (ErrUnavailable). A refusal of step 4 is written
// after the transaction is rolled back, so it is traced although nothing was
// written, and its own failure never turns the refusal into anything else.
//
// Nothing here talks to kagent: membership rights live in the gateway
// database and access.Decide asks kagent for nothing on these actions. The
// request carries the zero (unavailable) kagent level, so no code path can
// rely on it.
type Service struct {
	db      *sql.DB
	archive ArchiveGuard
	groups  bool    // the account policy exposes groups
	journal Journal // optional trace of the mutations (WithJournal); nil when off
	// groupSync: the roles that count are the effective ones of migration 0011
	// and active synchronized memberships are protected (WithGroupSync).
	groupSync bool
}

// NewService returns a Service. The archive guard is mandatory: with nil the
// service would be unable to refuse changes to an archived group. The account
// policy (the one the provisioner runs with) is mandatory too and has no
// default: under "personal" there are no groups and every operation is refused
// before the database is touched (ReasonGroupsDisabled); "groups" and "both"
// open group membership.
//
// Options are explicit activations. Without any, the Service is exactly the one
// of issue #10: nothing is journaled and migration 0027 is not needed.
func NewService(db *sql.DB, archive ArchiveGuard, policy provision.Policy, opts ...ServiceOption) (*Service, error) {
	if db == nil {
		return nil, errors.New("memberships: nil database")
	}
	if archive == nil {
		return nil, errors.New("memberships: an archive guard is required")
	}
	if _, err := provision.ParsePolicy(string(policy)); err != nil {
		return nil, errors.New("memberships: an account policy is required (personal, groups or both)")
	}
	s := &Service{db: db, archive: archive, groups: policy != provision.PolicyPersonal}
	for _, opt := range opts {
		if err := opt(s); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Add adds an existing account to a group with role. Only admin, member and
// reader can be granted; ownership moves only through TransferOwnership.
func (s *Service) Add(ctx context.Context, actor access.UserID, t tenant.ID, target access.UserID, role access.Role) (Member, error) {
	err := s.execute(ctx, op{action: access.ActionMembershipAdd, actor: actor, tenant: t, target: &target, newRole: role},
		func(ctx context.Context, tx *sql.Tx, _ facts) error {
			ok, err := userExists(ctx, tx, target)
			if err != nil {
				return err
			}
			if !ok {
				return ErrNotFound
			}
			_, err = tx.ExecContext(ctx,
				`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, $3)`,
				t.String(), target.String(), string(role))
			return err
		})
	if err != nil {
		return Member{}, err
	}
	return Member{TenantID: t, UserID: target, Role: role}, nil
}

// ChangeRole changes the role of a member to admin, member or reader.
func (s *Service) ChangeRole(ctx context.Context, actor access.UserID, t tenant.ID, target access.UserID, role access.Role) (Member, error) {
	err := s.execute(ctx, op{action: access.ActionMembershipChangeRole, actor: actor, tenant: t, target: &target, newRole: role},
		func(ctx context.Context, tx *sql.Tx, f facts) error {
			return setRole(ctx, tx, t, target, f.targetHeld.manual, role)
		})
	if err != nil {
		return Member{}, err
	}
	return Member{TenantID: t, UserID: target, Role: role}, nil
}

// Remove removes another account from a group.
func (s *Service) Remove(ctx context.Context, actor access.UserID, t tenant.ID, target access.UserID) error {
	return s.execute(ctx, op{action: access.ActionMembershipRemove, actor: actor, tenant: t, target: &target},
		func(ctx context.Context, tx *sql.Tx, _ facts) error {
			return deleteMember(ctx, tx, t, target)
		})
}

// Leave removes the actor from a group. Only the membership of that group is
// deleted: the account, its other groups and its personal tenant are kept. An
// owner must transfer ownership first (ErrOwnerMustTransfer).
func (s *Service) Leave(ctx context.Context, actor access.UserID, t tenant.ID) error {
	return s.execute(ctx, op{action: access.ActionMembershipLeave, actor: actor, tenant: t},
		func(ctx context.Context, tx *sql.Tx, _ facts) error {
			return deleteMember(ctx, tx, t, actor)
		})
}

// TransferOwnership makes target (an admin or member) the owner and turns the
// actor into an admin, atomically: the group has an owner before, during and
// after, and never two owners created by this call.
func (s *Service) TransferOwnership(ctx context.Context, actor access.UserID, t tenant.ID, target access.UserID) error {
	return s.execute(ctx, op{action: access.ActionOwnershipTransfer, actor: actor, tenant: t, target: &target},
		func(ctx context.Context, tx *sql.Tx, f facts) error {
			// Promote first so that the last owner guard sees two owners when
			// it checks the demotion of the actor.
			if err := setRole(ctx, tx, t, target, f.targetHeld.manual, access.RoleOwner); err != nil {
				return err
			}
			return setRole(ctx, tx, t, actor, access.RoleOwner, access.RoleAdmin)
		})
}

// op describes one operation.
type op struct {
	action  access.Action
	actor   access.UserID
	tenant  tenant.ID
	target  *access.UserID // nil for Leave
	newRole access.Role
	corr    string // correlation id of the call, for the journal
}

// facts are the server-side records Decide ran on. actor and target carry the
// effective role (the one that counts for access.Decide); actorHeld and
// targetHeld keep where that role comes from. Without GroupSync both are the
// manual row.
type facts struct {
	actor      *access.Membership // nil when the actor is not a member
	target     *access.Target     // nil for Leave
	actorHeld  standing
	targetHeld standing
}

var errRetry = errors.New("memberships: transaction conflict")

func (s *Service) execute(ctx context.Context, o op, apply func(context.Context, *sql.Tx, facts) error) error {
	if !s.groups {
		return &DeniedError{Reason: ReasonGroupsDisabled}
	}
	if s.journal != nil {
		o.corr = correlationFor(ctx)
	}
	var err error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err = s.once(ctx, o, apply); !errors.Is(err, errRetry) {
			return err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return unavailable(err)
}

func (s *Service) once(ctx context.Context, o op, apply func(context.Context, *sql.Tx, facts) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return classify(err)
	}
	defer func() { _ = tx.Rollback() }()

	var refused *JournalEntry
	if err := s.run(ctx, tx, o, apply, &refused); err != nil {
		if refused != nil {
			// Release the connection and the tenant lock first: the refusal is
			// then written on its own, after the rollback.
			_ = tx.Rollback()
			s.recordDenied(ctx, *refused)
		}
		return classify(err)
	}
	return classify(tx.Commit())
}

// recordDenied writes the entry of a refusal. It must not change the outcome
// of the call, so the error is dropped (the journal reports it itself), and it
// completes even when the request was cancelled meanwhile.
func (s *Service) recordDenied(ctx context.Context, e JournalEntry) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), deniedTimeout)
	defer cancel()
	_ = s.journal.RecordDenied(ctx, s.db, e)
}

// run executes the steps of an operation in tx. When access.Decide refuses and
// a journal is active, *refused is set to the entry of the refusal.
func (s *Service) run(ctx context.Context, tx *sql.Tx, o op, apply func(context.Context, *sql.Tx, facts) error, refused **JournalEntry) error {
	rec, found, err := lockTenant(ctx, tx, o.tenant)
	if err != nil {
		return err
	}
	if !found {
		// Same answer as a tenant the actor is not a member of.
		return &DeniedError{Reason: access.ReasonNotMember}
	}

	archived, err := s.archive.Archived(ctx, tx, o.tenant)
	if err != nil {
		return unavailable(err)
	}
	rec.Archived = archived

	var f facts
	if f.actorHeld, err = s.loadStanding(ctx, tx, o.tenant, o.actor, true); err != nil {
		return err
	}
	if f.actorHeld.effective != "" {
		f.actor = &access.Membership{TenantID: o.tenant, UserID: o.actor, Role: f.actorHeld.effective}
	}
	req := access.Request{
		Actor:           o.actor,
		Action:          o.action,
		Tenant:          rec,
		RequestedTenant: o.tenant,
		Membership:      f.actor,
		NewRole:         o.newRole,
		// Kagent is left at its zero value (unavailable): these actions never
		// reach kagent.
	}
	if o.target != nil {
		if f.targetHeld, err = s.loadStanding(ctx, tx, o.tenant, *o.target, true); err != nil {
			return err
		}
		f.target = &access.Target{TenantID: o.tenant, UserID: *o.target, Role: f.targetHeld.effective}
		req.Target = f.target
	}

	if d := access.Decide(req); !d.Allowed {
		if d.Reason == access.ReasonKagentUnavailable {
			return unavailable(errors.New("memberships: unexpected kagent dependency"))
		}
		s.noteRefusal(refused, o, f, d.Reason)
		if o.action == access.ActionMembershipLeave && d.Reason == access.ReasonRoleNotPermitted &&
			f.actor != nil && f.actor.Role == access.RoleOwner {
			return ErrOwnerMustTransfer
		}
		return &DeniedError{Reason: d.Reason}
	}
	if err := s.guardSynced(o, f); err != nil {
		return err
	}
	if err := apply(ctx, tx, f); err != nil {
		return err
	}
	if s.journal != nil {
		if err := s.journal.RecordAllowed(ctx, tx, o.entry(o.corr, f, "")); err != nil {
			return unavailable(err)
		}
	}
	return nil
}

func (s *Service) noteRefusal(refused **JournalEntry, o op, f facts, reason access.Reason) {
	if s.journal == nil {
		return
	}
	e := o.entry(o.corr, f, reason)
	*refused = &e
}

// lockTenant locks the tenant row and returns its stored record, without the
// archive flag. found is false when the tenant does not exist.
func lockTenant(ctx context.Context, tx *sql.Tx, id tenant.ID) (access.Tenant, bool, error) {
	return readTenant(ctx, tx, id, true)
}

// readTenant reads the stored record of a tenant, without the archive flag,
// and locks its row when lock is set (the read-only list does not).
func readTenant(ctx context.Context, tx *sql.Tx, id tenant.ID, lock bool) (rec access.Tenant, found bool, err error) {
	var kind string
	var owner sql.NullString
	q := `SELECT kind, personal_owner_user_id::text FROM tenants WHERE id = $1::uuid`
	if lock {
		q += ` FOR NO KEY UPDATE`
	}
	err = tx.QueryRowContext(ctx, q, id.String()).Scan(&kind, &owner)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return access.Tenant{}, false, nil
	case err != nil:
		return access.Tenant{}, false, err
	}
	rec = access.Tenant{ID: id, Kind: access.TenantKind(kind)}
	if owner.Valid {
		if rec.PersonalOwner, err = access.ParseUserID(owner.String); err != nil {
			return access.Tenant{}, false, err
		}
	}
	return rec, true, nil
}

// loadMembership reads one manual membership row, and locks it when lock is
// set. It returns nil when the account has none.
func loadMembership(ctx context.Context, tx *sql.Tx, t tenant.ID, u access.UserID, lock bool) (*access.Membership, error) {
	var role string
	q := `SELECT role FROM memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`
	if lock {
		q += ` FOR UPDATE`
	}
	err := tx.QueryRowContext(ctx, q, t.String(), u.String()).Scan(&role)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, err
	}
	return &access.Membership{TenantID: t, UserID: u, Role: access.Role(role)}, nil
}

func userExists(ctx context.Context, tx *sql.Tx, u access.UserID) (bool, error) {
	var one int
	// FOR KEY SHARE keeps the account from being deleted before the insert.
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id = $1::uuid FOR KEY SHARE`, u.String()).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, err
	}
	return true, nil
}

// guardOwnerLoss refuses to take the ownership away from the last owner of a
// tenant. The tenant row must be locked by the caller: owner membership
// changes of one tenant are then serialized, so the count cannot change
// between this check and the write.
func guardOwnerLoss(ctx context.Context, tx *sql.Tx, t tenant.ID, role access.Role) error {
	if role != access.RoleOwner {
		return nil
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT user_id FROM memberships WHERE tenant_id = $1::uuid AND role = 'owner' FOR UPDATE`, t.String())
	if err != nil {
		return err
	}
	defer rows.Close()
	owners := 0
	for rows.Next() {
		owners++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if owners <= 1 {
		return ErrLastOwner
	}
	return nil
}

// deleteMember deletes a membership, re-reading its role under the row lock
// and refusing to delete the last owner. It is independent of access.Decide,
// which already refuses to remove an owner: the guard also holds if the
// permission matrix is relaxed or another caller reuses it.
func deleteMember(ctx context.Context, tx *sql.Tx, t tenant.ID, u access.UserID) error {
	m, err := loadMembership(ctx, tx, t, u, true)
	if err != nil {
		return err
	}
	if m == nil {
		return conflict(errors.New("membership already gone"))
	}
	if err := guardOwnerLoss(ctx, tx, t, m.Role); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx,
		`DELETE FROM memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid AND role = $3`,
		t.String(), u.String(), string(m.Role))
	return mustChangeOne(res, err)
}

// setRole changes a role, expecting the role that Decide saw, and refuses to
// demote the last owner.
func setRole(ctx context.Context, tx *sql.Tx, t tenant.ID, u access.UserID, from, to access.Role) error {
	if from == access.RoleOwner && to != access.RoleOwner {
		if err := guardOwnerLoss(ctx, tx, t, from); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE memberships SET role = $4 WHERE tenant_id = $1::uuid AND user_id = $2::uuid AND role = $3`,
		t.String(), u.String(), string(from), string(to))
	return mustChangeOne(res, err)
}

func mustChangeOne(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return conflict(errors.New("membership changed concurrently"))
	}
	return nil
}

// classify maps an error to the closed set of outcomes. Unknown errors are
// ErrUnavailable: an unclassified failure never grants anything.
func classify(err error) error {
	if err == nil {
		return nil
	}
	for _, known := range []error{ErrForbidden, ErrNotFound, ErrOwnerMustTransfer, ErrLastOwner, ErrSyncedMembership, ErrConflict, ErrUnavailable, errRetry} {
		if errors.Is(err, known) {
			return err
		}
	}
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		switch state.SQLState() {
		case "40001", "40P01": // serialization_failure, deadlock_detected
			return errRetry
		case "23505", "23514", "23503": // unique, check (deferred invariants), foreign key
			return conflict(err)
		}
	}
	return unavailable(err)
}
