package access

import (
	"errors"
	"regexp"

	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Role is a membership role, as stored in memberships.role (migration 0001).
type Role string

// The four roles accepted by the memberships_role_check constraint.
const (
	RoleOwner  Role = "owner"
	RoleAdmin  Role = "admin"
	RoleMember Role = "member"
	RoleReader Role = "reader"
)

func (r Role) valid() bool {
	switch r {
	case RoleOwner, RoleAdmin, RoleMember, RoleReader:
		return true
	}
	return false
}

// TenantKind is tenants.kind (migration 0001).
type TenantKind string

// The two tenant kinds accepted by the tenants_kind_check constraint.
const (
	KindPersonal TenantKind = "personal"
	KindGroup    TenantKind = "group"
)

var canonicalUUID = regexp.MustCompile(`\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z`)

const nilUUID = "00000000-0000-0000-0000-000000000000"

// ErrInvalidUserID reports an account identifier that is not a canonical UUID.
var ErrInvalidUserID = errors.New("user id must be a canonical lowercase UUID")

// UserID is the gateway account identifier (users.id), never an OIDC subject
// and never an email. The zero value is not a valid account.
type UserID struct{ value string }

// ParseUserID accepts only the canonical lowercase 8-4-4-4-12 form, like the
// tenant identifier, so an account has a single textual form in comparisons.
func ParseUserID(s string) (UserID, error) {
	if !canonicalUUID.MatchString(s) || s == nilUUID {
		return UserID{}, ErrInvalidUserID
	}
	return UserID{value: s}, nil
}

// String returns the canonical textual form.
func (u UserID) String() string { return u.value }

func (u UserID) valid() bool { return u.value != "" }

// Tenant is the authoritative record of the tenant the resource belongs to.
// Archived is not part of migration 0001 yet (group lifecycle, issue #8): the
// caller supplies it from wherever #8 stores it.
type Tenant struct {
	ID tenant.ID
	// Kind is KindPersonal or KindGroup.
	Kind TenantKind
	// PersonalOwner is tenants.personal_owner_user_id. Set exactly for a
	// personal tenant.
	PersonalOwner UserID
	Archived      bool
}

func (t Tenant) valid() bool {
	if t.ID.String() == "" {
		return false
	}
	switch t.Kind {
	case KindPersonal:
		return t.PersonalOwner.valid()
	case KindGroup:
		return !t.PersonalOwner.valid()
	}
	return false
}

// Membership is the actor's row in memberships, as loaded from the store.
type Membership struct {
	TenantID tenant.ID
	UserID   UserID
	Role     Role
}

// ShareLevel is how widely a conversation is shared inside its group. The zero
// value is private.
type ShareLevel int

// Sharing levels, ordered from the most to the least restrictive.
const (
	ShareNone       ShareLevel = iota // private to its creator
	ShareRead                         // group members may read
	ShareContribute                   // group members with write role may also send messages
)

func (s ShareLevel) valid() bool { return s >= ShareNone && s <= ShareContribute }

// Session is the gateway's view of a conversation record. Conversation content
// and lifecycle stay in kagent. Only tenant, creator and sharing level are
// needed here.
type Session struct {
	TenantID      tenant.ID
	CreatorUserID UserID
	Share         ShareLevel
}

// Target is the membership a membership action is aimed at.
type Target struct {
	TenantID tenant.ID
	UserID   UserID
	// Role is the target's current role. Empty when the target is not a member.
	Role Role
}

// KagentLevel is the strongest grant verified for this actor, tenant, resource
// and action. Never reuse a grant across sessions or operations. Its zero
// value is KagentUnavailable so that a forgotten field fails closed.
type KagentLevel int

// Levels reported by the kagent side, ordered from the most to the least
// restrictive. Any other value is treated as unavailable.
const (
	KagentUnavailable KagentLevel = iota // kagent could not answer: nothing that needs it is allowed
	KagentNoAccess                       // kagent answered and grants nothing
	KagentRead                           // may read catalogue and sessions
	KagentWrite                          // may also create, execute, share and delete
)

func (l KagentLevel) valid() bool { return l >= KagentUnavailable && l <= KagentWrite }

// Kagent is what kagent granted the actor for this request. How it is
// obtained is outside this package (contract validation is issue #2).
type Kagent struct {
	Level KagentLevel
	// MaxShare is the widest sharing level kagent can enforce. The zero value
	// means it cannot enforce any sharing.
	MaxShare ShareLevel
}

// Request carries every fact Decide needs. Nothing in it is read from a
// browser request: the caller fills it from authoritative stores.
type Request struct {
	// Actor is the verified gateway account.
	Actor  UserID
	Action Action
	// Tenant is the stored record of the tenant that owns the resource.
	Tenant Tenant
	// RequestedTenant is the tenant the caller asked for (for instance the path
	// segment). It must be the tenant that owns the resource.
	RequestedTenant tenant.ID
	// Membership is the actor's membership in Tenant, nil when there is none or
	// the lookup failed.
	Membership *Membership
	// Session is required by, and only by, the actions on an existing session.
	Session *Session
	// Target is required by membership actions on another account.
	Target *Target
	// NewRole is the role to grant for ActionMembershipAdd and
	// ActionMembershipChangeRole.
	NewRole Role
	// ShareLevel is the level requested by ActionSessionShare.
	ShareLevel ShareLevel
	Kagent     Kagent
}

// Reason explains a decision with a closed set of codes that carry no
// user data, so they are safe to log.
type Reason string

// Decision reasons.
const (
	ReasonAllowed             Reason = "allowed"
	ReasonUnknownAction       Reason = "unknown_action"
	ReasonInvalidRequest      Reason = "invalid_request"
	ReasonInvalidActor        Reason = "invalid_actor"
	ReasonInvalidTenant       Reason = "invalid_tenant"
	ReasonTenantMismatch      Reason = "tenant_mismatch"
	ReasonNotMember           Reason = "not_member"
	ReasonMembershipMismatch  Reason = "membership_mismatch"
	ReasonPersonalPrivate     Reason = "personal_tenant_private"
	ReasonPersonalUnsupported Reason = "personal_tenant_unsupported"
	ReasonTenantArchived      Reason = "tenant_archived"
	ReasonRoleNotPermitted    Reason = "role_not_permitted"
	ReasonSessionPrivate      Reason = "session_private"
	ReasonCreatorOnly         Reason = "creator_only"
	ReasonInvalidShare        Reason = "invalid_share"
	ReasonRoleChangeDenied    Reason = "role_change_denied"
	ReasonKagentUnavailable   Reason = "kagent_unavailable"
	ReasonKagentDenied        Reason = "kagent_denied"
)

// Decision is the outcome of Decide. The zero value is a refusal.
type Decision struct {
	Allowed bool
	Reason  Reason
}

// Sentinel errors for adapters. ErrUnavailable means kagent could not answer,
// which is a service failure and not an authorisation verdict. Neither lets a
// request through.
var (
	ErrForbidden   = errors.New("access: forbidden")
	ErrUnavailable = errors.New("access: kagent unavailable")
)

// Err returns nil for an allowed decision, ErrUnavailable when kagent was
// unavailable and ErrForbidden otherwise.
func (d Decision) Err() error {
	switch {
	case d.Allowed:
		return nil
	case d.Reason == ReasonKagentUnavailable:
		return ErrUnavailable
	default:
		return ErrForbidden
	}
}
