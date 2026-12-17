package access

// Action is something an account asks to do. The set is closed: Decide refuses
// any other value.
type Action string

// Actions of the permission matrix.
const (
	ActionTenantView    Action = "tenant.view"
	ActionTenantRename  Action = "tenant.rename"
	ActionTenantArchive Action = "tenant.archive"

	ActionMembershipList       Action = "membership.list"
	ActionMembershipAdd        Action = "membership.add"
	ActionMembershipChangeRole Action = "membership.change_role"
	ActionMembershipRemove     Action = "membership.remove"
	ActionMembershipLeave      Action = "membership.leave"
	ActionOwnershipTransfer    Action = "ownership.transfer"

	ActionAgentList Action = "agent.list"
	ActionAgentUse  Action = "agent.use"

	ActionSessionCreate      Action = "session.create"
	ActionSessionList        Action = "session.list"
	ActionSessionRead        Action = "session.read"
	ActionSessionSendMessage Action = "session.send_message"
	ActionSessionInterrupt   Action = "session.interrupt"
	ActionSessionApproveTool Action = "session.approve_tool"
	ActionSessionDelete      Action = "session.delete"
	ActionSessionShare       Action = "session.share"
	ActionSessionUnshare     Action = "session.unshare"
)

// roleSet is a small bit set of roles.
type roleSet uint8

const (
	bitOwner roleSet = 1 << iota
	bitAdmin
	bitMember
	bitReader
)

const (
	everyone   = bitOwner | bitAdmin | bitMember | bitReader
	writers    = bitOwner | bitAdmin | bitMember
	managers   = bitOwner | bitAdmin
	ownerOnly  = bitOwner
	nonOwners  = bitAdmin | bitMember | bitReader
	noKagent   = KagentUnavailable // the zero level: the action never reaches kagent
	needsRead  = KagentRead
	needsWrite = KagentWrite
)

func (s roleSet) has(r Role) bool {
	switch r {
	case RoleOwner:
		return s&bitOwner != 0
	case RoleAdmin:
		return s&bitAdmin != 0
	case RoleMember:
		return s&bitMember != 0
	case RoleReader:
		return s&bitReader != 0
	}
	return false
}

// resource says which extra record an action needs.
type resource int

const (
	resNone    resource = iota // tenant level
	resSession                 // an existing session
	resTarget                  // another account's membership
)

type rule struct {
	roles     roleSet
	groupOnly bool
	res       resource
	kagent    KagentLevel
	// check holds the action specific rules. It returns "" to allow.
	check func(Request, Role) Reason
}

var rules = map[Action]rule{
	ActionTenantView:    {roles: everyone, kagent: noKagent},
	ActionTenantRename:  {roles: managers, groupOnly: true, kagent: noKagent},
	ActionTenantArchive: {roles: ownerOnly, groupOnly: true, kagent: noKagent},

	ActionMembershipList:       {roles: managers, groupOnly: true, kagent: noKagent},
	ActionMembershipAdd:        {roles: managers, groupOnly: true, res: resTarget, kagent: noKagent, check: checkAdd},
	ActionMembershipChangeRole: {roles: managers, groupOnly: true, res: resTarget, kagent: noKagent, check: checkChangeRole},
	ActionMembershipRemove:     {roles: managers, groupOnly: true, res: resTarget, kagent: noKagent, check: checkRemove},
	// An owner must transfer ownership first: the last owner guard needs the
	// owner count, which only the transactional layer (issue #10) can know.
	ActionMembershipLeave:   {roles: nonOwners, groupOnly: true, kagent: noKagent},
	ActionOwnershipTransfer: {roles: ownerOnly, groupOnly: true, res: resTarget, kagent: noKagent, check: checkTransfer},

	ActionAgentList: {roles: everyone, kagent: needsRead},
	ActionAgentUse:  {roles: writers, kagent: needsWrite},

	ActionSessionCreate:      {roles: writers, kagent: needsWrite},
	ActionSessionList:        {roles: everyone, kagent: needsRead},
	ActionSessionRead:        {roles: everyone, res: resSession, kagent: needsRead, check: checkRead},
	ActionSessionSendMessage: {roles: writers, res: resSession, kagent: needsWrite, check: checkSend},
	ActionSessionInterrupt:   {roles: writers, res: resSession, kagent: needsWrite, check: checkCreatorOnly},
	ActionSessionApproveTool: {roles: writers, res: resSession, kagent: needsWrite, check: checkCreatorOnly},
	ActionSessionDelete:      {roles: writers, res: resSession, kagent: needsWrite, check: checkCreatorOnly},
	ActionSessionShare:       {roles: writers, groupOnly: true, res: resSession, kagent: needsWrite, check: checkShare},
	ActionSessionUnshare:     {roles: everyone, groupOnly: true, res: resSession, kagent: needsWrite, check: checkUnshare},
}

// Actions returns every action of the matrix.
func Actions() []Action {
	out := make([]Action, 0, len(rules))
	for a := range rules {
		out = append(out, a)
	}
	return out
}

// effectiveShare is the sharing level that counts. A personal tenant has a
// single member and no sharing, so a stray flag there grants nothing.
func effectiveShare(r Request) ShareLevel {
	if r.Tenant.Kind != KindGroup {
		return ShareNone
	}
	return r.Session.Share
}

func isCreator(r Request) bool { return r.Session.CreatorUserID == r.Actor }

// privateOrCreatorOnly explains a refusal on a session the actor did not create.
func privateOrCreatorOnly(r Request) Reason {
	if effectiveShare(r) == ShareNone {
		return ReasonSessionPrivate
	}
	return ReasonCreatorOnly
}

func checkRead(r Request, _ Role) Reason {
	if isCreator(r) || effectiveShare(r) >= ShareRead {
		return ""
	}
	return ReasonSessionPrivate
}

func checkSend(r Request, _ Role) Reason {
	if isCreator(r) || effectiveShare(r) >= ShareContribute {
		return ""
	}
	if effectiveShare(r) == ShareNone {
		return ReasonSessionPrivate
	}
	return ReasonCreatorOnly
}

// checkCreatorOnly covers interrupt, tool approval and delete. A share, even
// contributive, never extends them: approvals stay bound to their author.
func checkCreatorOnly(r Request, _ Role) Reason {
	if isCreator(r) {
		return ""
	}
	return privateOrCreatorOnly(r)
}

func checkShare(r Request, _ Role) Reason {
	if !isCreator(r) {
		return privateOrCreatorOnly(r)
	}
	if r.ShareLevel != ShareRead && r.ShareLevel != ShareContribute {
		return ReasonInvalidShare
	}
	return ""
}

// checkUnshare lets the creator withdraw a share whatever their role is now,
// and lets an owner or admin revoke a share. Moderation revokes only: it
// reveals nothing and is refused on a private conversation.
func checkUnshare(r Request, role Role) Reason {
	if isCreator(r) {
		return ""
	}
	if effectiveShare(r) == ShareNone {
		return ReasonSessionPrivate
	}
	if role == RoleOwner || role == RoleAdmin {
		return ""
	}
	return ReasonCreatorOnly
}

// assignable are the roles a membership action may grant. Ownership is only
// ever given by ActionOwnershipTransfer.
func assignable(role Role) bool {
	return role == RoleAdmin || role == RoleMember || role == RoleReader
}

// adminMayManage are the roles an admin may add, demote or remove.
func adminMayManage(role Role) bool { return role == RoleMember || role == RoleReader }

func checkAdd(r Request, actor Role) Reason {
	if r.Target.UserID == r.Actor || r.Target.Role != "" || !assignable(r.NewRole) {
		return ReasonRoleChangeDenied
	}
	if actor == RoleAdmin && !adminMayManage(r.NewRole) {
		return ReasonRoleChangeDenied
	}
	return ""
}

func checkChangeRole(r Request, actor Role) Reason {
	if r.Target.UserID == r.Actor || !assignable(r.NewRole) || !r.Target.Role.valid() || r.Target.Role == RoleOwner {
		return ReasonRoleChangeDenied
	}
	if actor == RoleAdmin && !(adminMayManage(r.Target.Role) && adminMayManage(r.NewRole)) {
		return ReasonRoleChangeDenied
	}
	return ""
}

func checkRemove(r Request, actor Role) Reason {
	if r.Target.UserID == r.Actor || !r.Target.Role.valid() || r.Target.Role == RoleOwner {
		return ReasonRoleChangeDenied
	}
	if actor == RoleAdmin && !adminMayManage(r.Target.Role) {
		return ReasonRoleChangeDenied
	}
	return ""
}

func checkTransfer(r Request, _ Role) Reason {
	if r.Target.UserID == r.Actor || (r.Target.Role != RoleAdmin && r.Target.Role != RoleMember) {
		return ReasonRoleChangeDenied
	}
	return ""
}
