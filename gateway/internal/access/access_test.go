package access_test

import (
	"errors"
	"fmt"
	"sort"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

const (
	tenantAID   = "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	tenantBID   = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	personalID  = "11111111-2222-4333-8444-555555555555"
	aliceID     = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	bobID       = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	carolID     = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	allRolesLen = 4
)

var allRoles = []access.Role{access.RoleOwner, access.RoleAdmin, access.RoleMember, access.RoleReader}

func mustTenant(t testing.TB, s string) tenant.ID {
	t.Helper()
	id, err := tenant.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustUser(t testing.TB, s string) access.UserID {
	t.Helper()
	id, err := access.ParseUserID(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

type fx struct {
	t                 testing.TB
	tA, tB, tPersonal tenant.ID
	alice, bob, carol access.UserID
	fullKagent        access.Kagent
}

func newFx(t testing.TB) fx {
	return fx{
		t: t, tA: mustTenant(t, tenantAID), tB: mustTenant(t, tenantBID), tPersonal: mustTenant(t, personalID),
		alice: mustUser(t, aliceID), bob: mustUser(t, bobID), carol: mustUser(t, carolID),
		fullKagent: access.Kagent{Level: access.KagentWrite, MaxShare: access.ShareContribute},
	}
}

// group returns a request by alice, holding role in the active group A, with
// no resource and a fully capable kagent.
func (f fx) group(role access.Role, action access.Action) access.Request {
	return access.Request{
		Actor:           f.alice,
		Action:          action,
		Tenant:          access.Tenant{ID: f.tA, Kind: access.KindGroup},
		RequestedTenant: f.tA,
		Membership:      &access.Membership{TenantID: f.tA, UserID: f.alice, Role: role},
		Kagent:          f.fullKagent,
	}
}

func (f fx) personal(action access.Action) access.Request {
	return access.Request{
		Actor:           f.alice,
		Action:          action,
		Tenant:          access.Tenant{ID: f.tPersonal, Kind: access.KindPersonal, PersonalOwner: f.alice},
		RequestedTenant: f.tPersonal,
		Membership:      &access.Membership{TenantID: f.tPersonal, UserID: f.alice, Role: access.RoleOwner},
		Kagent:          f.fullKagent,
	}
}

func (f fx) session(creator access.UserID, share access.ShareLevel) *access.Session {
	return &access.Session{TenantID: f.tA, CreatorUserID: creator, Share: share}
}

// legit builds the canonical well-formed request for action in the group:
// alice acts on her own resource, or on a plain member/reader target.
func (f fx) legit(role access.Role, action access.Action) access.Request {
	r := f.group(role, action)
	switch action {
	case access.ActionMembershipAdd:
		r.Target = &access.Target{TenantID: f.tA, UserID: f.bob}
		r.NewRole = access.RoleReader
	case access.ActionMembershipChangeRole:
		r.Target = &access.Target{TenantID: f.tA, UserID: f.bob, Role: access.RoleMember}
		r.NewRole = access.RoleReader
	case access.ActionMembershipRemove:
		r.Target = &access.Target{TenantID: f.tA, UserID: f.bob, Role: access.RoleReader}
	case access.ActionOwnershipTransfer:
		r.Target = &access.Target{TenantID: f.tA, UserID: f.bob, Role: access.RoleMember}
	case access.ActionSessionRead, access.ActionSessionSendMessage, access.ActionSessionInterrupt,
		access.ActionSessionApproveTool, access.ActionSessionDelete:
		r.Session = f.session(f.alice, access.ShareNone)
	case access.ActionSessionShare:
		r.Session = f.session(f.alice, access.ShareNone)
		r.ShareLevel = access.ShareRead
	case access.ActionSessionUnshare:
		r.Session = f.session(f.alice, access.ShareRead)
	}
	return r
}

func allowed(r access.Request) bool { return access.Decide(r).Allowed }

// The permission matrix, written as the specification (group, active, own
// resource, kagent fully capable). Columns: owner, admin, member, reader.
var matrix = map[access.Action][allRolesLen]bool{
	access.ActionTenantView:           {true, true, true, true},
	access.ActionTenantRename:         {true, true, false, false},
	access.ActionTenantArchive:        {true, false, false, false},
	access.ActionMembershipList:       {true, true, false, false},
	access.ActionMembershipAdd:        {true, true, false, false},
	access.ActionMembershipChangeRole: {true, true, false, false},
	access.ActionMembershipRemove:     {true, true, false, false},
	access.ActionMembershipLeave:      {false, true, true, true},
	access.ActionOwnershipTransfer:    {true, false, false, false},
	access.ActionAgentList:            {true, true, true, true},
	access.ActionAgentUse:             {true, true, true, false},
	access.ActionSessionCreate:        {true, true, true, false},
	access.ActionSessionList:          {true, true, true, true},
	access.ActionSessionRead:          {true, true, true, true},
	access.ActionSessionSendMessage:   {true, true, true, false},
	access.ActionSessionInterrupt:     {true, true, true, false},
	access.ActionSessionApproveTool:   {true, true, true, false},
	access.ActionSessionDelete:        {true, true, true, false},
	access.ActionSessionShare:         {true, true, true, false},
	access.ActionSessionUnshare:       {true, true, true, true},
}

func TestMatrixCoversEveryDeclaredAction(t *testing.T) {
	var declared, specified []string
	for _, a := range access.Actions() {
		declared = append(declared, string(a))
	}
	for a := range matrix {
		specified = append(specified, string(a))
	}
	sort.Strings(declared)
	sort.Strings(specified)
	if fmt.Sprint(declared) != fmt.Sprint(specified) {
		t.Fatalf("declared actions %v differ from specified matrix %v", declared, specified)
	}
}

func TestRoleActionMatrix(t *testing.T) {
	f := newFx(t)
	for action, want := range matrix {
		for i, role := range allRoles {
			t.Run(fmt.Sprintf("%s/%s", action, role), func(t *testing.T) {
				d := access.Decide(f.legit(role, action))
				if d.Allowed != want[i] {
					t.Fatalf("Decide(%s as %s) = %+v, want allowed=%v", action, role, d, want[i])
				}
			})
		}
	}
}

func TestDefaultDeny(t *testing.T) {
	f := newFx(t)
	t.Run("zero request", func(t *testing.T) {
		if allowed(access.Request{}) {
			t.Fatal("zero Request must be denied")
		}
	})
	t.Run("unknown action", func(t *testing.T) {
		r := f.group(access.RoleOwner, "tenant.destroy")
		if d := access.Decide(r); d.Allowed || d.Reason != access.ReasonUnknownAction {
			t.Fatalf("got %+v", d)
		}
	})
	t.Run("invalid role", func(t *testing.T) {
		for _, role := range []access.Role{"", "root", "Owner", "superadmin"} {
			if allowed(f.group(role, access.ActionTenantView)) {
				t.Fatalf("role %q must be denied", role)
			}
		}
	})
	t.Run("no membership", func(t *testing.T) {
		r := f.group(access.RoleOwner, access.ActionTenantView)
		r.Membership = nil
		if d := access.Decide(r); d.Allowed || d.Reason != access.ReasonNotMember {
			t.Fatalf("got %+v", d)
		}
	})
	t.Run("invalid actor", func(t *testing.T) {
		r := f.group(access.RoleOwner, access.ActionTenantView)
		r.Actor = access.UserID{}
		r.Membership.UserID = access.UserID{}
		if allowed(r) {
			t.Fatal("empty actor must be denied")
		}
	})
	t.Run("invalid tenant kind", func(t *testing.T) {
		r := f.group(access.RoleOwner, access.ActionTenantView)
		r.Tenant.Kind = "organization"
		if allowed(r) {
			t.Fatal("unknown tenant kind must be denied")
		}
	})
	t.Run("zero tenant", func(t *testing.T) {
		r := f.group(access.RoleOwner, access.ActionTenantView)
		r.Tenant.ID = tenant.ID{}
		r.RequestedTenant = tenant.ID{}
		r.Membership.TenantID = tenant.ID{}
		if allowed(r) {
			t.Fatal("zero tenant must be denied")
		}
	})
	t.Run("group tenant carrying a personal owner is inconsistent", func(t *testing.T) {
		r := f.group(access.RoleOwner, access.ActionTenantView)
		r.Tenant.PersonalOwner = f.alice
		if allowed(r) {
			t.Fatal("inconsistent tenant record must be denied")
		}
	})
}

func TestParseUserIDAcceptsOnlyCanonicalLowercaseUUIDs(t *testing.T) {
	if _, err := access.ParseUserID(aliceID); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "ALICE", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", "00000000-0000-0000-0000-000000000000", aliceID + "\n", "user@example.org"} {
		if _, err := access.ParseUserID(bad); err == nil {
			t.Fatalf("ParseUserID(%q) must fail", bad)
		}
	}
}

func TestPersonalTenantIsExclusiveToItsOwner(t *testing.T) {
	f := newFx(t)
	personalAllowed := []access.Action{
		access.ActionTenantView, access.ActionAgentList, access.ActionAgentUse, access.ActionSessionCreate,
		access.ActionSessionList,
	}
	for _, a := range personalAllowed {
		if !allowed(f.personal(a)) {
			t.Errorf("owner must be allowed %s in own personal tenant", a)
		}
	}
	for _, a := range []access.Action{access.ActionSessionRead, access.ActionSessionSendMessage, access.ActionSessionInterrupt,
		access.ActionSessionApproveTool, access.ActionSessionDelete} {
		r := f.personal(a)
		r.Session = &access.Session{TenantID: f.tPersonal, CreatorUserID: f.alice}
		if !allowed(r) {
			t.Errorf("owner must be allowed %s on own session in personal tenant", a)
		}
	}

	t.Run("no group features in a personal tenant", func(t *testing.T) {
		for _, a := range []access.Action{
			access.ActionTenantRename, access.ActionTenantArchive, access.ActionMembershipList, access.ActionMembershipAdd,
			access.ActionMembershipChangeRole, access.ActionMembershipRemove, access.ActionMembershipLeave,
			access.ActionOwnershipTransfer, access.ActionSessionShare, access.ActionSessionUnshare,
		} {
			r := f.legit(access.RoleOwner, a)
			r.Tenant = access.Tenant{ID: f.tPersonal, Kind: access.KindPersonal, PersonalOwner: f.alice}
			r.RequestedTenant = f.tPersonal
			r.Membership = &access.Membership{TenantID: f.tPersonal, UserID: f.alice, Role: access.RoleOwner}
			if r.Session != nil {
				r.Session.TenantID = f.tPersonal
			}
			if r.Target != nil {
				r.Target.TenantID = f.tPersonal
			}
			if allowed(r) {
				t.Errorf("%s must be denied in a personal tenant", a)
			}
		}
	})

	t.Run("a sharing flag on a personal session grants nothing to anyone", func(t *testing.T) {
		r := f.personal(access.ActionSessionRead)
		r.Actor = f.bob
		r.Membership = &access.Membership{TenantID: f.tPersonal, UserID: f.bob, Role: access.RoleReader}
		r.Session = &access.Session{TenantID: f.tPersonal, CreatorUserID: f.alice, Share: access.ShareContribute}
		if allowed(r) {
			t.Fatal("another account must not read a personal session")
		}
	})

	t.Run("any other account is refused whatever role it claims", func(t *testing.T) {
		for _, role := range allRoles {
			for _, a := range access.Actions() {
				r := f.personal(a)
				r.Actor = f.bob
				r.Membership = &access.Membership{TenantID: f.tPersonal, UserID: f.bob, Role: role}
				if allowed(r) {
					t.Errorf("bob with claimed role %s must be denied %s in alice's personal tenant", role, a)
				}
			}
		}
	})

	t.Run("owner of the personal tenant needs the owner role", func(t *testing.T) {
		r := f.personal(access.ActionTenantView)
		r.Membership.Role = access.RoleAdmin
		if allowed(r) {
			t.Fatal("personal owner membership with a non owner role must be denied")
		}
	})

	t.Run("a missing membership is denied even for the recorded owner", func(t *testing.T) {
		r := f.personal(access.ActionTenantView)
		r.Membership = nil
		if allowed(r) {
			t.Fatal("must be denied without a verified membership")
		}
	})
}

func TestNoElevationAcrossTenants(t *testing.T) {
	f := newFx(t)
	otherGroup := access.Tenant{ID: f.tB, Kind: access.KindGroup}
	personal := access.Tenant{ID: f.tPersonal, Kind: access.KindPersonal, PersonalOwner: f.bob}

	for _, role := range allRoles {
		for _, a := range access.Actions() {
			// alice holds the role in A and asks for tenant B or a personal tenant.
			for name, target := range map[string]access.Tenant{"other group": otherGroup, "personal": personal} {
				r := f.legit(role, a)
				r.Tenant = target
				r.RequestedTenant = target.ID
				// membership still belongs to A: presenting it for another tenant is a forgery.
				if allowed(r) {
					t.Errorf("%s of A must not gain %s in %s", role, a, name)
				}
				if r.Session != nil {
					r.Session.TenantID = target.ID
				}
				if r.Target != nil {
					r.Target.TenantID = target.ID
				}
				if allowed(r) {
					t.Errorf("%s of A with rewritten resources must not gain %s in %s", role, a, name)
				}
			}
		}
	}

	t.Run("admin of A is not a member of B", func(t *testing.T) {
		r := f.legit(access.RoleAdmin, access.ActionTenantView)
		r.Tenant, r.RequestedTenant = otherGroup, f.tB
		r.Membership = nil
		if d := access.Decide(r); d.Allowed || d.Reason != access.ReasonNotMember {
			t.Fatalf("got %+v", d)
		}
	})
	t.Run("membership of another account is refused", func(t *testing.T) {
		r := f.legit(access.RoleOwner, access.ActionTenantView)
		r.Membership = &access.Membership{TenantID: f.tA, UserID: f.bob, Role: access.RoleOwner}
		if d := access.Decide(r); d.Allowed || d.Reason != access.ReasonMembershipMismatch {
			t.Fatalf("got %+v", d)
		}
	})
	t.Run("path tenant differs from the tenant of the stored resource", func(t *testing.T) {
		r := f.legit(access.RoleOwner, access.ActionSessionRead)
		r.RequestedTenant = f.tB
		if d := access.Decide(r); d.Allowed || d.Reason != access.ReasonTenantMismatch {
			t.Fatalf("got %+v", d)
		}
	})
	t.Run("session stored in another tenant than the one authorised", func(t *testing.T) {
		r := f.legit(access.RoleOwner, access.ActionSessionRead)
		r.Session = &access.Session{TenantID: f.tB, CreatorUserID: f.alice, Share: access.ShareContribute}
		if d := access.Decide(r); d.Allowed || d.Reason != access.ReasonTenantMismatch {
			t.Fatalf("got %+v", d)
		}
	})
	t.Run("membership target of another tenant", func(t *testing.T) {
		r := f.legit(access.RoleOwner, access.ActionMembershipRemove)
		r.Target.TenantID = f.tB
		if d := access.Decide(r); d.Allowed || d.Reason != access.ReasonTenantMismatch {
			t.Fatalf("got %+v", d)
		}
	})
}

func TestPrivateSessionsAreNeverImplicitlyAccessible(t *testing.T) {
	f := newFx(t)
	creatorOnly := []access.Action{
		access.ActionSessionRead, access.ActionSessionSendMessage, access.ActionSessionInterrupt,
		access.ActionSessionApproveTool, access.ActionSessionDelete, access.ActionSessionShare, access.ActionSessionUnshare,
	}
	for _, role := range allRoles {
		for _, a := range creatorOnly {
			t.Run(fmt.Sprintf("%s/%s", role, a), func(t *testing.T) {
				r := f.legit(role, a)
				r.Session = f.session(f.bob, access.ShareNone)
				d := access.Decide(r)
				if d.Allowed {
					t.Fatalf("%s must not %s a private session of another member", role, a)
				}
				if role != access.RoleReader && d.Reason != access.ReasonSessionPrivate {
					t.Fatalf("%s refused %s for %q, want session_private", role, a, d.Reason)
				}
			})
		}
	}
}

func TestSharedSessions(t *testing.T) {
	f := newFx(t)
	type c struct {
		share access.ShareLevel
		a     access.Action
		want  [allRolesLen]bool // owner, admin, member, reader
	}
	cases := []c{
		{access.ShareRead, access.ActionSessionRead, [4]bool{true, true, true, true}},
		{access.ShareRead, access.ActionSessionSendMessage, [4]bool{}},
		{access.ShareContribute, access.ActionSessionRead, [4]bool{true, true, true, true}},
		{access.ShareContribute, access.ActionSessionSendMessage, [4]bool{true, true, true, false}},
		// Whatever the sharing level, these stay with the creator.
		{access.ShareContribute, access.ActionSessionInterrupt, [4]bool{}},
		{access.ShareContribute, access.ActionSessionApproveTool, [4]bool{}},
		{access.ShareContribute, access.ActionSessionDelete, [4]bool{}},
		{access.ShareContribute, access.ActionSessionShare, [4]bool{}},
		// Revoking a share is a moderation right of owner and admin only.
		{access.ShareRead, access.ActionSessionUnshare, [4]bool{true, true, false, false}},
		{access.ShareContribute, access.ActionSessionUnshare, [4]bool{true, true, false, false}},
	}
	for _, tc := range cases {
		for i, role := range allRoles {
			t.Run(fmt.Sprintf("share=%d/%s/%s", tc.share, tc.a, role), func(t *testing.T) {
				r := f.legit(role, tc.a)
				r.Session = f.session(f.bob, tc.share)
				if got := allowed(r); got != tc.want[i] {
					t.Fatalf("allowed=%v, want %v", got, tc.want[i])
				}
			})
		}
	}

	t.Run("a demoted creator keeps read and revocation but loses execution", func(t *testing.T) {
		own := f.session(f.alice, access.ShareContribute)
		for a, want := range map[access.Action]bool{
			access.ActionSessionRead: true, access.ActionSessionUnshare: true,
			access.ActionSessionSendMessage: false, access.ActionSessionApproveTool: false, access.ActionSessionShare: false,
		} {
			r := f.legit(access.RoleReader, a)
			r.Session = own
			if got := allowed(r); got != want {
				t.Errorf("reader creator %s allowed=%v, want %v", a, got, want)
			}
		}
	})

	t.Run("malformed session records are denied", func(t *testing.T) {
		for name, s := range map[string]*access.Session{
			"no creator":    {TenantID: f.tA, Share: access.ShareRead},
			"unknown share": {TenantID: f.tA, CreatorUserID: f.bob, Share: access.ShareLevel(42)},
		} {
			r := f.legit(access.RoleOwner, access.ActionSessionRead)
			r.Session = s
			if allowed(r) {
				t.Errorf("%s must be denied", name)
			}
		}
	})
}

func TestSessionShareRules(t *testing.T) {
	f := newFx(t)
	t.Run("share level must be read or contribute", func(t *testing.T) {
		for _, lvl := range []access.ShareLevel{access.ShareNone, access.ShareLevel(9)} {
			r := f.legit(access.RoleMember, access.ActionSessionShare)
			r.ShareLevel = lvl
			if allowed(r) {
				t.Errorf("share level %d must be denied", lvl)
			}
		}
		for _, lvl := range []access.ShareLevel{access.ShareRead, access.ShareContribute} {
			r := f.legit(access.RoleMember, access.ActionSessionShare)
			r.ShareLevel = lvl
			if !allowed(r) {
				t.Errorf("share level %d must be allowed", lvl)
			}
		}
	})
	t.Run("refused when kagent cannot enforce the requested level", func(t *testing.T) {
		r := f.legit(access.RoleMember, access.ActionSessionShare)
		r.ShareLevel = access.ShareContribute
		r.Kagent.MaxShare = access.ShareRead
		if d := access.Decide(r); d.Allowed || d.Reason != access.ReasonKagentDenied {
			t.Fatalf("got %+v", d)
		}
		r.ShareLevel = access.ShareRead
		if !allowed(r) {
			t.Fatal("read share enforceable by kagent must be allowed")
		}
		r.Kagent.MaxShare = access.ShareLevel(99)
		if allowed(r) {
			t.Fatal("an unknown kagent sharing capability must fail closed")
		}
		r.Kagent.MaxShare = access.ShareNone
		if allowed(r) {
			t.Fatal("kagent without share support must refuse every share")
		}
	})
}

func TestMembershipHierarchy(t *testing.T) {
	f := newFx(t)
	type c struct {
		name   string
		role   access.Role
		a      access.Action
		target access.UserID
		cur    access.Role
		next   access.Role
		want   bool
	}
	cases := []c{
		// add
		{"owner adds a reader", access.RoleOwner, access.ActionMembershipAdd, f.bob, "", access.RoleReader, true},
		{"owner adds an admin", access.RoleOwner, access.ActionMembershipAdd, f.bob, "", access.RoleAdmin, true},
		{"owner cannot add an owner", access.RoleOwner, access.ActionMembershipAdd, f.bob, "", access.RoleOwner, false},
		{"admin adds a member", access.RoleAdmin, access.ActionMembershipAdd, f.bob, "", access.RoleMember, true},
		{"admin cannot add an admin", access.RoleAdmin, access.ActionMembershipAdd, f.bob, "", access.RoleAdmin, false},
		{"admin cannot add an owner", access.RoleAdmin, access.ActionMembershipAdd, f.bob, "", access.RoleOwner, false},
		{"add with unknown role", access.RoleOwner, access.ActionMembershipAdd, f.bob, "", "root", false},
		{"add with empty role", access.RoleOwner, access.ActionMembershipAdd, f.bob, "", "", false},
		{"add an existing member", access.RoleOwner, access.ActionMembershipAdd, f.bob, access.RoleMember, access.RoleReader, false},
		{"add oneself", access.RoleOwner, access.ActionMembershipAdd, f.alice, "", access.RoleReader, false},
		// change role
		{"owner promotes a member to admin", access.RoleOwner, access.ActionMembershipChangeRole, f.bob, access.RoleMember, access.RoleAdmin, true},
		{"owner demotes an admin", access.RoleOwner, access.ActionMembershipChangeRole, f.bob, access.RoleAdmin, access.RoleReader, true},
		{"owner cannot crown an owner", access.RoleOwner, access.ActionMembershipChangeRole, f.bob, access.RoleAdmin, access.RoleOwner, false},
		{"nobody demotes an owner", access.RoleOwner, access.ActionMembershipChangeRole, f.bob, access.RoleOwner, access.RoleMember, false},
		{"admin demotes a member", access.RoleAdmin, access.ActionMembershipChangeRole, f.bob, access.RoleMember, access.RoleReader, true},
		{"admin cannot promote a member to admin", access.RoleAdmin, access.ActionMembershipChangeRole, f.bob, access.RoleMember, access.RoleAdmin, false},
		{"admin cannot touch another admin", access.RoleAdmin, access.ActionMembershipChangeRole, f.bob, access.RoleAdmin, access.RoleMember, false},
		{"admin cannot touch the owner", access.RoleAdmin, access.ActionMembershipChangeRole, f.bob, access.RoleOwner, access.RoleMember, false},
		{"no self promotion by an admin", access.RoleAdmin, access.ActionMembershipChangeRole, f.alice, access.RoleAdmin, access.RoleOwner, false},
		{"no self promotion by a member", access.RoleMember, access.ActionMembershipChangeRole, f.alice, access.RoleMember, access.RoleAdmin, false},
		{"owner cannot change own role", access.RoleOwner, access.ActionMembershipChangeRole, f.alice, access.RoleOwner, access.RoleAdmin, false},
		{"change to unknown role", access.RoleOwner, access.ActionMembershipChangeRole, f.bob, access.RoleMember, "boss", false},
		{"change a non member", access.RoleOwner, access.ActionMembershipChangeRole, f.bob, "", access.RoleReader, false},
		// remove
		{"owner removes an admin", access.RoleOwner, access.ActionMembershipRemove, f.bob, access.RoleAdmin, "", true},
		{"owner cannot remove an owner", access.RoleOwner, access.ActionMembershipRemove, f.bob, access.RoleOwner, "", false},
		{"owner cannot remove oneself", access.RoleOwner, access.ActionMembershipRemove, f.alice, access.RoleOwner, "", false},
		{"admin removes a reader", access.RoleAdmin, access.ActionMembershipRemove, f.bob, access.RoleReader, "", true},
		{"admin cannot remove an admin", access.RoleAdmin, access.ActionMembershipRemove, f.bob, access.RoleAdmin, "", false},
		{"admin cannot remove the owner", access.RoleAdmin, access.ActionMembershipRemove, f.bob, access.RoleOwner, "", false},
		{"remove a non member", access.RoleOwner, access.ActionMembershipRemove, f.bob, "", "", false},
		// transfer
		{"owner transfers to an admin", access.RoleOwner, access.ActionOwnershipTransfer, f.bob, access.RoleAdmin, "", true},
		{"owner transfers to a member", access.RoleOwner, access.ActionOwnershipTransfer, f.bob, access.RoleMember, "", true},
		{"cannot transfer to a reader", access.RoleOwner, access.ActionOwnershipTransfer, f.bob, access.RoleReader, "", false},
		{"cannot transfer to a non member", access.RoleOwner, access.ActionOwnershipTransfer, f.bob, "", "", false},
		{"cannot transfer to oneself", access.RoleOwner, access.ActionOwnershipTransfer, f.alice, access.RoleOwner, "", false},
		{"admin cannot transfer", access.RoleAdmin, access.ActionOwnershipTransfer, f.bob, access.RoleMember, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := f.group(tc.role, tc.a)
			r.Target = &access.Target{TenantID: f.tA, UserID: tc.target, Role: tc.cur}
			r.NewRole = tc.next
			if got := allowed(r); got != tc.want {
				t.Fatalf("allowed=%v, want %v (%+v)", got, tc.want, access.Decide(r))
			}
		})
	}

	t.Run("owner must transfer before leaving", func(t *testing.T) {
		if allowed(f.group(access.RoleOwner, access.ActionMembershipLeave)) {
			t.Fatal("an owner must not leave directly")
		}
	})
	t.Run("missing or unexpected target", func(t *testing.T) {
		r := f.group(access.RoleOwner, access.ActionMembershipRemove)
		if allowed(r) {
			t.Fatal("remove without target must be denied")
		}
		r = f.group(access.RoleMember, access.ActionMembershipLeave)
		r.Target = &access.Target{TenantID: f.tA, UserID: f.bob, Role: access.RoleReader}
		if allowed(r) {
			t.Fatal("leave must only concern the caller")
		}
	})
	t.Run("a session or target on a tenant level action is refused", func(t *testing.T) {
		r := f.group(access.RoleOwner, access.ActionAgentList)
		r.Session = f.session(f.alice, access.ShareNone)
		if allowed(r) {
			t.Fatal("unexpected resource must be denied")
		}
		r = f.group(access.RoleOwner, access.ActionSessionRead)
		if allowed(r) {
			t.Fatal("session action without a session must be denied")
		}
	})
}

func TestArchivedGroupRefusesAllActivity(t *testing.T) {
	f := newFx(t)
	stillAllowed := map[access.Action]bool{access.ActionTenantView: true, access.ActionTenantArchive: true, access.ActionMembershipLeave: true}
	for _, role := range allRoles {
		for _, a := range access.Actions() {
			r := f.legit(role, a)
			r.Tenant.Archived = true
			d := access.Decide(r)
			wantAllowed := stillAllowed[a] && matrix[a][roleIndex(role)]
			if d.Allowed != wantAllowed {
				t.Errorf("archived: %s as %s allowed=%v, want %v (%+v)", a, role, d.Allowed, wantAllowed, d)
			}
			if !stillAllowed[a] && d.Reason != access.ReasonTenantArchived {
				t.Errorf("archived: %s as %s refused for %q, want tenant_archived", a, role, d.Reason)
			}
		}
	}
}

func roleIndex(r access.Role) int {
	for i, x := range allRoles {
		if x == r {
			return i
		}
	}
	return -1
}

func TestKagentIsARestrictiveCeiling(t *testing.T) {
	f := newFx(t)
	needsKagent := map[access.Action]access.KagentLevel{
		access.ActionAgentList: access.KagentRead, access.ActionSessionList: access.KagentRead, access.ActionSessionRead: access.KagentRead,
		access.ActionAgentUse: access.KagentWrite, access.ActionSessionCreate: access.KagentWrite,
		access.ActionSessionSendMessage: access.KagentWrite, access.ActionSessionInterrupt: access.KagentWrite,
		access.ActionSessionApproveTool: access.KagentWrite, access.ActionSessionDelete: access.KagentWrite,
		access.ActionSessionShare: access.KagentWrite, access.ActionSessionUnshare: access.KagentWrite,
	}

	t.Run("unavailable kagent denies every action that reaches it, without fallback", func(t *testing.T) {
		for a := range needsKagent {
			r := f.legit(access.RoleOwner, a)
			r.Kagent = access.Kagent{} // zero value: unavailable
			d := access.Decide(r)
			if d.Allowed || d.Reason != access.ReasonKagentUnavailable {
				t.Errorf("%s with unavailable kagent: %+v", a, d)
			}
			if !errors.Is(d.Err(), access.ErrUnavailable) {
				t.Errorf("%s: Err() = %v, want ErrUnavailable", a, d.Err())
			}
		}
	})

	t.Run("gateway only actions do not depend on kagent", func(t *testing.T) {
		for _, a := range access.Actions() {
			if _, ok := needsKagent[a]; ok {
				continue
			}
			r := f.legit(access.RoleOwner, a)
			r.Kagent = access.Kagent{}
			if want := matrix[a][0]; allowed(r) != want {
				t.Errorf("%s allowed=%v with kagent down, want %v", a, allowed(r), want)
			}
		}
	})

	t.Run("the most restrictive of gateway role and kagent right applies", func(t *testing.T) {
		for a, need := range needsKagent {
			for _, lvl := range []access.KagentLevel{access.KagentNoAccess, access.KagentRead, access.KagentWrite} {
				r := f.legit(access.RoleOwner, a)
				r.Kagent.Level = lvl
				want := lvl >= need
				if got := allowed(r); got != want {
					t.Errorf("%s with kagent level %d allowed=%v, want %v", a, lvl, got, want)
				}
			}
		}
	})

	t.Run("kagent never widens the gateway role", func(t *testing.T) {
		r := f.legit(access.RoleReader, access.ActionSessionSendMessage)
		r.Session = f.session(f.bob, access.ShareContribute)
		r.Kagent = f.fullKagent
		if allowed(r) {
			t.Fatal("a reader must stay unable to send even if kagent would allow it")
		}
	})

	t.Run("a role refusal wins over a kagent outage", func(t *testing.T) {
		r := f.legit(access.RoleReader, access.ActionSessionCreate)
		r.Kagent = access.Kagent{}
		if d := access.Decide(r); d.Reason != access.ReasonRoleNotPermitted {
			t.Fatalf("got %+v", d)
		}
	})

	t.Run("an unknown kagent level is treated as unavailable", func(t *testing.T) {
		r := f.legit(access.RoleOwner, access.ActionSessionCreate)
		r.Kagent.Level = access.KagentLevel(77)
		if allowed(r) {
			t.Fatal("unknown kagent level must not grant access")
		}
	})
}

func TestDecisionErr(t *testing.T) {
	if err := (access.Decision{Allowed: true, Reason: access.ReasonAllowed}).Err(); err != nil {
		t.Fatalf("allowed decision: Err() = %v", err)
	}
	denied := access.Decision{Reason: access.ReasonRoleNotPermitted}
	if err := denied.Err(); !errors.Is(err, access.ErrForbidden) || errors.Is(err, access.ErrUnavailable) {
		t.Fatalf("denied decision: Err() = %v", err)
	}
	if err := (access.Decision{}).Err(); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("zero Decision must be a refusal, got %v", err)
	}
}
