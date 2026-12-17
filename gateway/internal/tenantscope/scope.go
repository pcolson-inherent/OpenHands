package tenantscope

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Errors of a Scope. Run's refusals are httpapi.ErrForbidden and
// httpapi.ErrUnavailable (see Refusal), so the HTTP layer maps them unchanged.
var (
	// ErrScopeClosed reports a Scope used after its request ended.
	ErrScopeClosed = errors.New("tenantscope: scope closed")
	// ErrNoTenantFilter reports a statement that does not use $1, the tenant.
	ErrNoTenantFilter = errors.New("tenantscope: statement does not use $1, the tenant")
)

// ReasonPolicyExcluded is the refusal reason for a tenant kind that the
// deployment policy does not expose. Like the reasons of package access it
// carries no user data.
const ReasonPolicyExcluded access.Reason = "policy_excluded"

// Refusal is the error of a request that was refused. It matches
// httpapi.ErrForbidden with errors.Is. Reason is a closed code, safe to log.
// An unknown account, an unknown tenant and a non member all report
// access.ReasonNotMember, so a client cannot tell them apart.
type Refusal struct{ Reason access.Reason }

func (r *Refusal) Error() string { return httpapi.ErrForbidden.Error() + ": " + string(r.Reason) }
func (r *Refusal) Unwrap() error { return httpapi.ErrForbidden }

// unavailable matches httpapi.ErrUnavailable. Its text is static; the cause (a
// database or archive source failure) stays reachable with errors.Is and
// errors.As for the operator.
type unavailable struct{ cause error }

func (e *unavailable) Error() string   { return httpapi.ErrUnavailable.Error() }
func (e *unavailable) Unwrap() []error { return []error{httpapi.ErrUnavailable, e.cause} }

// Querier is the part of the transaction handed to an ArchiveCheck.
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// ArchiveCheck reports whether a group tenant is archived. It is mandatory: the
// archived state belongs to the group lifecycle (issue #8), which this package
// neither stores nor queries. The integrator wires #8's own lookup here. It runs
// inside the request transaction, only for a group tenant of which the account
// is a member, and an error refuses the request as unavailable: an unknown
// state is never read as "active".
type ArchiveCheck func(ctx context.Context, q Querier, t tenant.ID) (archived bool, err error)

// Config holds everything a Scoper needs. There is no default for any field.
type Config struct {
	// DB is the pool of the gateway role. It must not own the resource tables
	// nor bypass row level security. The caller owns its lifetime.
	DB *sql.DB
	// Policy is provision.ParsePolicy of the deployment setting.
	Policy provision.Policy
	// GroupSync, when true and Policy exposes groups (groups or both), reads
	// the effective_memberships view of migration 0011 instead of memberships.
	// The role is then the strongest active manual or synchronized role, and
	// the cache version includes both row versions. The personal policy keeps
	// the manual statement of migration 0001.
	GroupSync bool
	// Archive is the archive source of issue #8.
	Archive ArchiveCheck
	// CursorKey signs pagination cursors, at least 32 random bytes.
	CursorKey []byte
}

// Scoper opens request scopes. It holds configuration only and is safe for
// concurrent use.
type Scoper struct {
	db      *sql.DB
	policy  provision.Policy
	archive ArchiveCheck
	key     []byte
	facts   string
}

// New validates cfg. An incomplete configuration is an error: nothing falls
// back to a looser behaviour.
func New(cfg Config) (*Scoper, error) {
	if cfg.DB == nil {
		return nil, errors.New("tenantscope: nil database")
	}
	if _, err := provision.ParsePolicy(string(cfg.Policy)); err != nil {
		return nil, err
	}
	if cfg.Archive == nil {
		return nil, errors.New("tenantscope: the archive check of issue #8 is required")
	}
	if len(cfg.CursorKey) < minKeyLen {
		return nil, fmt.Errorf("tenantscope: cursor key must be at least %d bytes", minKeyLen)
	}
	facts := loadFacts
	if cfg.GroupSync && (cfg.Policy == provision.PolicyGroups || cfg.Policy == provision.PolicyBoth) {
		facts = loadFactsEffective
	}
	return &Scoper{db: cfg.DB, policy: cfg.Policy, archive: cfg.Archive, key: append([]byte(nil), cfg.CursorKey...), facts: facts}, nil
}

// Request describes one operation on one tenant. Every field comes from the
// server: Identity from the Authenticator, Tenant from the path.
type Request struct {
	Identity httpapi.Identity
	Tenant   tenant.ID
	Action   access.Action
	// Kagent is what kagent granted for this request. The zero value is
	// unavailable and refuses every action that needs kagent.
	Kagent access.Kagent
	// KagentLookup, when set, replaces Kagent. It is called at most once, only
	// when every other rule (policy, membership, archive, role) already allows
	// the action, so kagent is never asked about a request the gateway refuses.
	// An error is a service failure (httpapi.ErrUnavailable), never an allowance.
	KagentLookup func(context.Context) (access.Kagent, error)
	// Session, Target, NewRole and ShareLevel are the extra facts access.Decide
	// needs for the actions that name them. The caller loads them from the
	// authoritative stores, inside the tenant of Tenant.
	Session    *access.Session
	Target     *access.Target
	NewRole    access.Role
	ShareLevel access.ShareLevel
}

// Authorize implements httpapi.Authorizer: the account must be allowed to view
// the tenant. It opens and closes a scope and runs nothing in it.
func (s *Scoper) Authorize(ctx context.Context, id httpapi.Identity, t tenant.ID) error {
	return s.Run(ctx, Request{Identity: id, Tenant: t, Action: access.ActionTenantView},
		func(context.Context, *Scope) error { return nil })
}

// loadFacts reads, in one statement, the account of the identity, the tenant
// and the account's membership in it. It reads no other tenant. No row means an
// unknown account or an unknown tenant. The last column identifies this very
// membership row: the transaction that wrote it (xmin) and its creation time.
// A role change rewrites the row and a readmission creates a new one, so the
// value differs after every change of what the account may do in the tenant.
const loadFacts = `
SELECT r.user_id::text, t.kind, COALESCE(t.personal_owner_user_id::text, ''), COALESCE(m.role, ''),
       COALESCE(m.xmin::text, '') || '/' || COALESCE(m.created_at::text, '')
FROM external_references r
JOIN tenants t ON t.id = $3::uuid
LEFT JOIN memberships m ON m.tenant_id = t.id AND m.user_id = r.user_id
WHERE r.issuer = $1 AND r.subject = $2`

// loadFactsEffective is loadFacts for a deployment that enables group
// synchronization. The effective role comes from effective_memberships
// (migration 0011), which combines manual memberships with active synchronized
// grants of group tenants, keeps the strongest role and ignores expired or
// malformed synchronized rows. The last column is the cache version: it carries
// the manual row version and the synchronized row version, including its expiry,
// in addition to the effective role kept separately by admitted.epoch. A change
// of either right therefore produces a different epoch, and expiration drops or
// lowers the effective role without serving a value built under the old one.
const loadFactsEffective = `
SELECT r.user_id::text, t.kind, COALESCE(t.personal_owner_user_id::text, ''), COALESCE(e.role, ''),
       COALESCE(m.xmin::text, '') || '/' || COALESCE(m.role, '') || '/' || COALESCE(m.created_at::text, '') || '|' ||
       COALESCE(s.xmin::text, '') || '/' || COALESCE(s.role, '') || '/' || COALESCE(s.created_at::text, '') || '/' || COALESCE(s.expires_at::text, '') || '|' ||
       COALESCE(e.role, '')
FROM external_references r
JOIN tenants t ON t.id = $3::uuid
LEFT JOIN effective_memberships e ON e.tenant_id = t.id AND e.user_id = r.user_id
LEFT JOIN memberships m ON m.tenant_id = t.id AND m.user_id = r.user_id
LEFT JOIN synced_memberships s ON s.tenant_id = t.id AND s.user_id = r.user_id
WHERE r.issuer = $1 AND r.subject = $2`

// Run executes fn in the scope of req. fn is not called unless the request is
// allowed. The transaction commits if fn returns nil; any error from fn is
// returned as is, after a rollback. The Scope and every cursor opened from it
// are closed when Run returns.
//
// Refusals match httpapi.ErrForbidden (see Refusal). A failure of the database,
// of the archive check or of kagent matches httpapi.ErrUnavailable. fn may be
// run for several requests at once, each with its own Scope.
func (s *Scoper) Run(ctx context.Context, req Request, fn func(context.Context, *Scope) error) (err error) {
	if !validKey(req.Identity.Issuer) || !validKey(req.Identity.Subject) {
		return &Refusal{access.ReasonInvalidActor}
	}
	if req.Tenant == (tenant.ID{}) {
		return &Refusal{access.ReasonTenantMismatch}
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return &unavailable{err}
	}
	scope := &Scope{started: time.Now(), tx: tx, tenant: req.Tenant, key: s.key}
	// Whatever happens, including a panic in fn, the request ends closed and
	// rolled back unless it was committed (Rollback after Commit is a no-op).
	defer func() {
		scope.closed.Store(true)
		_ = tx.Rollback()
		// Release fills after commit, rollback or an ambiguous commit error.
		scope.cleanupMu.Lock()
		cleanups := scope.invalidations
		scope.invalidations = nil
		scope.cleanupMu.Unlock()
		for _, cleanup := range cleanups {
			cleanup()
		}
	}()

	adm, err := s.admit(ctx, tx, req)
	if err != nil {
		return err
	}
	actor := adm.actor
	scope.actor, scope.role, scope.epoch = adm.actor, adm.role, adm.epoch

	if _, err := tx.ExecContext(ctx,
		`SELECT set_config('gateway.tenant_id', $1, true), set_config('gateway.user_id', $2, true)`,
		req.Tenant.String(), actor.String()); err != nil {
		return &unavailable{err}
	}
	if err := fn(ctx, scope); err != nil {
		return err
	}
	scope.closed.Store(true)
	if err := tx.Commit(); err != nil {
		return &unavailable{err}
	}
	return nil
}

// admitted is what admit establishes for an allowed request.
type admitted struct {
	actor access.UserID
	role  access.Role
	// epoch identifies the rights the account holds in the tenant: its
	// membership row (manual only, or manual and synchronized with
	// GroupSync) and the archived state of the group, as read now.
	epoch string
}

// admit establishes the facts and applies the policy, the archive check and
// access.Decide, in that order. The order is part of the contract: an account
// that is not a member learns nothing about the tenant (not its kind, not the
// policy, not its archived state), and neither the archive source nor kagent is
// consulted for it.
func (s *Scoper) admit(ctx context.Context, q Querier, req Request) (admitted, error) {
	var user, kind, owner, role, row string
	err := q.QueryRowContext(ctx, s.facts, req.Identity.Issuer, req.Identity.Subject, req.Tenant.String()).
		Scan(&user, &kind, &owner, &role, &row)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return admitted{}, &Refusal{access.ReasonNotMember}
	case err != nil:
		return admitted{}, &unavailable{err}
	}

	actor, err := access.ParseUserID(user)
	if err != nil {
		return admitted{}, &unavailable{err}
	}
	if role == "" {
		return admitted{}, &Refusal{access.ReasonNotMember}
	}
	rec := access.Tenant{ID: req.Tenant, Kind: access.TenantKind(kind)}
	if owner != "" {
		if rec.PersonalOwner, err = access.ParseUserID(owner); err != nil {
			return admitted{}, &unavailable{err}
		}
	}
	if !s.exposes(rec.Kind) {
		return admitted{}, &Refusal{ReasonPolicyExcluded}
	}
	if rec.Kind == access.KindGroup {
		if rec.Archived, err = s.archive(ctx, q, req.Tenant); err != nil {
			return admitted{}, &unavailable{err}
		}
		// The first read may predate a role change committed while waiting
		// for the tenant lock. READ COMMITTED gives this query a fresh snapshot.
		// Membership writers must update tenants.lock_version before commit.
		var currentUser string
		err = q.QueryRowContext(ctx, s.facts, req.Identity.Issuer, req.Identity.Subject, req.Tenant.String()).Scan(&currentUser, &kind, &owner, &role, &row)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return admitted{}, &unavailable{err}
		}
		if err != nil || currentUser != user || role == "" || kind != string(access.KindGroup) {
			return admitted{}, &Refusal{access.ReasonNotMember}
		}
	}

	decide := func(k access.Kagent) access.Decision {
		return access.Decide(access.Request{
			Actor:           actor,
			Action:          req.Action,
			Tenant:          rec,
			RequestedTenant: req.Tenant,
			Membership:      &access.Membership{TenantID: req.Tenant, UserID: actor, Role: access.Role(role)},
			Session:         req.Session,
			Target:          req.Target,
			NewRole:         req.NewRole,
			ShareLevel:      req.ShareLevel,
			Kagent:          k,
		})
	}
	first := req.Kagent
	if req.KagentLookup != nil {
		first = access.Kagent{}
	}
	d := decide(first)
	if req.KagentLookup != nil && d.Reason == access.ReasonKagentUnavailable {
		granted, err := req.KagentLookup(ctx)
		if err != nil {
			return admitted{}, &unavailable{err}
		}
		d = decide(granted)
	}
	switch err := d.Err(); {
	case err == nil:
		return admitted{actor: actor, role: access.Role(role), epoch: fmt.Sprintf("%s|%s|%t", role, row, rec.Archived)}, nil
	case errors.Is(err, access.ErrUnavailable):
		return admitted{}, &unavailable{err}
	default:
		return admitted{}, &Refusal{d.Reason}
	}
}

// exposes applies the deployment policy. A tenant kind that the policy hides is
// kept in the database and is simply unreachable.
func (s *Scoper) exposes(kind access.TenantKind) bool {
	switch kind {
	case access.KindPersonal:
		return s.policy == provision.PolicyPersonal || s.policy == provision.PolicyBoth
	case access.KindGroup:
		return s.policy == provision.PolicyGroups || s.policy == provision.PolicyBoth
	}
	return false
}

// validKey rejects an identity part that cannot be a stored key, before it
// reaches the database. It does not trim or rewrite: keys compare byte for byte.
func validKey(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == 0 {
			return false
		}
	}
	return true
}

// Scope is the tenant context of one request. It is valid only inside the
// callback of Run. It holds no connection of its own: its statements run in the
// request transaction, which is gone when the request ends.
type Scope struct {
	tx            *sql.Tx
	tenant        tenant.ID
	actor         access.UserID
	role          access.Role
	epoch         string // see admitted.epoch
	key           []byte
	closed        atomic.Bool
	started       time.Time
	cleanupMu     sync.Mutex
	invalidations map[any]func() // one cleanup per cache touched by this transaction
}

// Tenant is the tenant of the request.
func (s *Scope) Tenant() tenant.ID { return s.tenant }

// Actor is the verified gateway account.
func (s *Scope) Actor() access.UserID { return s.actor }

// Role is the actor's role in the tenant, read when the request began.
func (s *Scope) Role() access.Role { return s.role }

var usesTenant = regexp.MustCompile(`\$1(?:[^0-9]|\z)`)

// bind prepends the tenant as $1. A statement that never uses $1 cannot be
// filtered by tenant and is refused. This is a guardrail against forgetting the
// filter, not a SQL parser: row level security is the enforced boundary.
func (s *Scope) bind(query string, args []any) ([]any, error) {
	if s.closed.Load() {
		return nil, ErrScopeClosed
	}
	if !usesTenant.MatchString(query) {
		return nil, ErrNoTenantFilter
	}
	return append([]any{s.tenant.String()}, args...), nil
}

// Query runs a statement in the request transaction. $1 is the tenant; args
// start at $2. The rows are closed when the request ends.
func (s *Scope) Query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	bound, err := s.bind(query, args)
	if err != nil {
		return nil, err
	}
	return s.tx.QueryContext(ctx, query, bound...)
}

// QueryRow runs a statement expected to return one row and scans it into dest.
// $1 is the tenant. It returns sql.ErrNoRows when there is none.
func (s *Scope) QueryRow(ctx context.Context, dest []any, query string, args ...any) error {
	bound, err := s.bind(query, args)
	if err != nil {
		return err
	}
	return s.tx.QueryRowContext(ctx, query, bound...).Scan(dest...)
}

// Exec runs a statement that returns no rows. $1 is the tenant.
func (s *Scope) Exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	bound, err := s.bind(query, args)
	if err != nil {
		return nil, err
	}
	return s.tx.ExecContext(ctx, query, bound...)
}
