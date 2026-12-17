package access

import "github.com/pcolson-inherent/openhands/gateway/internal/tenant"

func deny(r Reason) Decision { return Decision{Reason: r} }

// Decide applies the rules documented on the package and returns the first
// refusal, or an allowance. It is pure and never panics on a malformed
// request: anything it cannot interpret is a refusal.
func Decide(r Request) Decision {
	rl, ok := rules[r.Action]
	if !ok {
		return deny(ReasonUnknownAction)
	}
	if !r.Actor.valid() {
		return deny(ReasonInvalidActor)
	}
	if !r.Tenant.valid() {
		return deny(ReasonInvalidTenant)
	}
	if reason := checkShape(r, rl); reason != "" {
		return deny(reason)
	}

	m := r.Membership
	if m == nil {
		return deny(ReasonNotMember)
	}
	if m.TenantID != r.Tenant.ID || m.UserID != r.Actor || !m.Role.valid() {
		return deny(ReasonMembershipMismatch)
	}

	if r.Tenant.Kind == KindPersonal && (r.Tenant.PersonalOwner != r.Actor || m.Role != RoleOwner) {
		return deny(ReasonPersonalPrivate)
	}
	if r.Tenant.Archived && r.Action != ActionTenantView &&
		r.Action != ActionTenantArchive && r.Action != ActionMembershipLeave {
		return deny(ReasonTenantArchived)
	}
	if rl.groupOnly && r.Tenant.Kind != KindGroup {
		return deny(ReasonPersonalUnsupported)
	}
	if !rl.roles.has(m.Role) {
		return deny(ReasonRoleNotPermitted)
	}
	if rl.check != nil {
		if reason := rl.check(r, m.Role); reason != "" {
			return deny(reason)
		}
	}
	if reason := checkKagent(r, rl.kagent); reason != "" {
		return deny(reason)
	}
	return Decision{Allowed: true, Reason: ReasonAllowed}
}

// checkShape validates tenant agreement and the presence of the resource the
// action needs, and refuses a resource the action does not take.
func checkShape(r Request, rl rule) Reason {
	var zero tenant.ID
	if r.RequestedTenant == zero || r.RequestedTenant != r.Tenant.ID {
		return ReasonTenantMismatch
	}
	switch rl.res {
	case resSession:
		s := r.Session
		if s == nil || r.Target != nil {
			return ReasonInvalidRequest
		}
		if s.TenantID != r.Tenant.ID {
			return ReasonTenantMismatch
		}
		if !s.CreatorUserID.valid() || !s.Share.valid() {
			return ReasonInvalidRequest
		}
	case resTarget:
		t := r.Target
		if t == nil || r.Session != nil {
			return ReasonInvalidRequest
		}
		if t.TenantID != r.Tenant.ID {
			return ReasonTenantMismatch
		}
		if !t.UserID.valid() {
			return ReasonInvalidRequest
		}
	default:
		if r.Session != nil || r.Target != nil {
			return ReasonInvalidRequest
		}
	}
	return ""
}

// checkKagent applies kagent as a ceiling above the gateway role. Actions that
// never reach kagent (membership and tenant administration live in the
// gateway database) do not depend on it.
func checkKagent(r Request, need KagentLevel) Reason {
	if need == noKagent {
		return ""
	}
	l := r.Kagent.Level
	if !l.valid() || l == KagentUnavailable {
		return ReasonKagentUnavailable
	}
	if l < need {
		return ReasonKagentDenied
	}
	// Refuse rather than share with a right kagent cannot enforce.
	if r.Action == ActionSessionShare && (!r.Kagent.MaxShare.valid() || r.ShareLevel > r.Kagent.MaxShare) {
		return ReasonKagentDenied
	}
	return ""
}
