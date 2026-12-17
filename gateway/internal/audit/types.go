package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Operation is what was attempted. It is an access.Action of the permission
// matrix, or one of the operations of this package.
type Operation string

// OpAuditRead is the consultation of a tenant journal.
const OpAuditRead Operation = "audit.read"

var knownOperations = func() map[Operation]struct{} {
	m := map[Operation]struct{}{OpAuditRead: {}}
	for _, a := range access.Actions() {
		m[Operation(a)] = struct{}{}
	}
	return m
}()

// Valid reports whether op belongs to the closed set.
func (op Operation) Valid() bool { _, ok := knownOperations[op]; return ok }

// roleOperations are the operations whose event may carry roles.
func (op Operation) carriesRoles() bool {
	switch access.Action(op) {
	case access.ActionMembershipAdd, access.ActionMembershipChangeRole,
		access.ActionMembershipRemove, access.ActionOwnershipTransfer:
		return true
	}
	return false
}

// Outcome is the decision.
type Outcome string

// The two outcomes.
const (
	OutcomeAllow Outcome = "allow"
	OutcomeDeny  Outcome = "deny"
)

// Valid reports whether o is allow or deny.
func (o Outcome) Valid() bool { return o == OutcomeAllow || o == OutcomeDeny }

// Reason codes added by this package to the closed access.Reason set.
const (
	// ReasonOther stands for a well-formed code this package does not know yet.
	ReasonOther access.Reason = "other"
	// ReasonAuditForbidden is a refused read without a more precise code.
	ReasonAuditForbidden access.Reason = "audit_read_forbidden"
	// ReasonAuthorizerUnavailable is a read refused because the membership
	// could not be verified.
	ReasonAuthorizerUnavailable access.Reason = "authorizer_unavailable"
)

var reasonSyntax = regexp.MustCompile(`\A[a-z][a-z0-9_]{0,47}\z`)

var knownReasons = map[access.Reason]struct{}{
	access.ReasonAllowed: {}, access.ReasonUnknownAction: {}, access.ReasonInvalidRequest: {},
	access.ReasonInvalidActor: {}, access.ReasonInvalidTenant: {}, access.ReasonTenantMismatch: {},
	access.ReasonNotMember: {}, access.ReasonMembershipMismatch: {}, access.ReasonPersonalPrivate: {},
	access.ReasonPersonalUnsupported: {}, access.ReasonTenantArchived: {}, access.ReasonRoleNotPermitted: {},
	access.ReasonSessionPrivate: {}, access.ReasonCreatorOnly: {}, access.ReasonInvalidShare: {},
	access.ReasonRoleChangeDenied: {}, access.ReasonKagentUnavailable: {}, access.ReasonKagentDenied: {},
	ReasonOther: {}, ReasonAuditForbidden: {}, ReasonAuthorizerUnavailable: {},
}

// ResourceType is the kind of record an operation touched.
type ResourceType string

// The closed set of resource kinds.
const (
	ResourceTenant     ResourceType = "tenant"
	ResourceMembership ResourceType = "membership"
	ResourceAgent      ResourceType = "agent"
	ResourceSession    ResourceType = "session"
	ResourceAuditLog   ResourceType = "audit_log"
)

// Valid reports whether t belongs to the closed set.
func (t ResourceType) Valid() bool {
	switch t {
	case ResourceTenant, ResourceMembership, ResourceAgent, ResourceSession, ResourceAuditLog:
		return true
	}
	return false
}

var uuidSyntax = regexp.MustCompile(`\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z`)

// Resource names what was touched: a kind and, when there is one, the
// canonical lowercase UUID of the record (a user id for a membership, the
// session id of the gateway record, a tenant id). Anything else is refused.
type Resource struct {
	Type ResourceType
	ID   string
}

// CorrelationID ties together the events of one request. Only lowercase
// hexadecimal and dashes, 16 to 64 characters, are accepted, so a client
// supplied header cannot smuggle text into the journal.
type CorrelationID struct{ value string }

var correlationSyntax = regexp.MustCompile(`\A[0-9a-f-]{16,64}\z`)

// ParseCorrelationID validates s.
func ParseCorrelationID(s string) (CorrelationID, error) {
	if !correlationSyntax.MatchString(s) {
		return CorrelationID{}, fmt.Errorf("%w: correlation id syntax", ErrInvalidEntry)
	}
	return CorrelationID{value: s}, nil
}

// NewCorrelationID returns a random 128-bit correlation id.
func NewCorrelationID() CorrelationID {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return CorrelationID{value: hex.EncodeToString(b[:])}
}

// String returns the textual form.
func (c CorrelationID) String() string { return c.value }

type correlationKey struct{}

// WithCorrelation stores id in ctx so that every event of a request shares it.
func WithCorrelation(ctx context.Context, id CorrelationID) context.Context {
	return context.WithValue(ctx, correlationKey{}, id)
}

// CorrelationFrom returns the id set by WithCorrelation.
func CorrelationFrom(ctx context.Context) (CorrelationID, bool) {
	id, ok := ctx.Value(correlationKey{}).(CorrelationID)
	return id, ok && id.value != ""
}

// Entry is what a caller reports. It has no time and no id: both are assigned
// by the Logger. Every field is required except Resource.ID and the roles.
type Entry struct {
	Correlation CorrelationID
	// Actor is the verified gateway account, never a subject or an e-mail.
	Actor access.UserID
	// Tenant is the authoritative tenant of the resource, which is also the
	// journal the event is readable in.
	Tenant    tenant.ID
	Operation Operation
	Outcome   Outcome
	// Reason is allowed for an allow, a refusal code for a deny.
	Reason   access.Reason
	Resource Resource
	// PreviousRole and NewRole trace a membership or ownership change. They are
	// refused on any other operation.
	PreviousRole access.Role
	NewRole      access.Role
}

// Event is a stored entry.
type Event struct {
	// ID is a random UUID assigned by the Logger.
	ID string
	// Time is the server time at recording, UTC, microsecond precision.
	Time time.Time
	Entry
	// Repeats is the number of identical refusals (same tenant, account,
	// operation and reason, in the same time window) that were counted instead
	// of written, after this one. It is set by a store that folds repeated
	// refusals, only on the first refusal of a window, and is zero everywhere
	// else, in particular on every allowed event: the event itself is never
	// modified, the count lives in its own table. Total refusals of the window
	// are 1 + Repeats.
	Repeats int64
	// LastRepeat is the server time of the latest counted repeat. It is the
	// zero time when Repeats is zero.
	LastRepeat time.Time
}

func roleKnown(r access.Role) bool {
	switch r {
	case access.RoleOwner, access.RoleAdmin, access.RoleMember, access.RoleReader:
		return true
	}
	return false
}

// ValidateStored rejects entries outside the closed vocabulary. Only the
// logger may normalize a new reason to ReasonOther before persistence.
func (e Entry) ValidateStored() error {
	normalized, err := e.normalize()
	if err != nil {
		return err
	}
	if normalized.Reason != e.Reason {
		return fmt.Errorf("%w: unknown reason", ErrInvalidEntry)
	}
	return nil
}

// normalize checks e against every typing rule and returns it with an unknown
// refusal code mapped to ReasonOther.
func (e Entry) normalize() (Entry, error) {
	bad := func(what string) (Entry, error) { return Entry{}, fmt.Errorf("%w: %s", ErrInvalidEntry, what) }
	switch {
	case e.Correlation.value == "":
		return bad("correlation id required")
	case e.Actor.String() == "":
		return bad("actor required")
	case e.Tenant.String() == "":
		return bad("tenant required")
	case !e.Operation.Valid():
		return bad("unknown operation")
	case !e.Outcome.Valid():
		return bad("unknown outcome")
	case !e.Resource.Type.Valid():
		return bad("unknown resource type")
	case e.Resource.ID != "" && !uuidSyntax.MatchString(e.Resource.ID):
		return bad("resource id must be a canonical uuid")
	}
	if e.Outcome == OutcomeAllow && e.Reason != access.ReasonAllowed {
		return bad("allow needs the allowed reason")
	}
	if e.Outcome == OutcomeDeny {
		switch {
		case e.Reason == access.ReasonAllowed:
			return bad("deny cannot carry the allowed reason")
		case !reasonSyntax.MatchString(string(e.Reason)):
			return bad("reason code syntax")
		}
		if _, ok := knownReasons[e.Reason]; !ok {
			e.Reason = ReasonOther
		}
	}
	if e.PreviousRole != "" || e.NewRole != "" {
		if !e.Operation.carriesRoles() {
			return bad("roles only on membership operations")
		}
		for _, r := range []access.Role{e.PreviousRole, e.NewRole} {
			if r != "" && !roleKnown(r) {
				return bad("unknown role")
			}
		}
	}
	return e, nil
}

// EntryFromDecision builds the entry of a decision of the access core. The
// event is attributed to the authoritative tenant of the resource, not to the
// tenant the caller asked for, so a cross-tenant attempt is visible to the
// tenant it targeted. When res has no type it defaults to the membership
// target, else to the tenant itself. The roles of a membership change come
// from the target's recorded role and the requested role.
func EntryFromDecision(corr CorrelationID, req access.Request, d access.Decision, res Resource) Entry {
	e := Entry{
		Correlation: corr,
		Actor:       req.Actor,
		Tenant:      req.Tenant.ID,
		Operation:   Operation(req.Action),
		Outcome:     OutcomeDeny,
		Reason:      d.Reason,
		Resource:    res,
	}
	if d.Allowed {
		e.Outcome = OutcomeAllow
	}
	if Operation(req.Action).carriesRoles() {
		e.NewRole = req.NewRole
		if req.Target != nil {
			e.PreviousRole = req.Target.Role
		}
	}
	if e.Resource.Type == "" {
		switch {
		case req.Target != nil:
			e.Resource = Resource{Type: ResourceMembership, ID: req.Target.UserID.String()}
		default:
			e.Resource = Resource{Type: ResourceTenant, ID: req.Tenant.ID.String()}
		}
	}
	return e
}
