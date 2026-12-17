package memberships

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

func byUser(ms []MemberInfo) map[access.UserID]MemberInfo {
	out := make(map[access.UserID]MemberInfo, len(ms))
	for _, m := range ms {
		out[m.UserID] = m
	}
	return out
}

func TestListShowsRolesProvenanceAndTheCurrentAccount(t *testing.T) {
	svc, f := newSyncService(t)
	ctx := context.Background()
	owner, _ := f.user()
	admin, _ := f.user()
	manualOnly, _ := f.user()
	syncedOnly, _ := f.user()
	both, _ := f.user()
	expiredOnly, _ := f.user()
	manualExpired, _ := f.user()
	outsider, _ := f.user()
	g := f.group(owner)
	f.member(g, admin, access.RoleAdmin)
	f.member(g, manualOnly, access.RoleMember)
	f.synced(g, syncedOnly, access.RoleAdmin, live)
	f.member(g, both, access.RoleReader)
	f.synced(g, both, access.RoleAdmin, live)
	f.synced(g, expiredOnly, access.RoleReader, -time.Minute)
	f.member(g, manualExpired, access.RoleMember)
	f.synced(g, manualExpired, access.RoleAdmin, -time.Minute)
	// Another group and the personal tenants must not leak into this list.
	other := f.group(outsider)
	f.member(other, syncedOnly, access.RoleReader)

	for _, actor := range []access.UserID{owner, admin, syncedOnly} {
		got, err := svc.List(ctx, actor, g)
		if err != nil {
			t.Fatalf("List as %s: %v", actor, err)
		}
		if len(got) != 6 {
			t.Fatalf("members = %d, want 6 (the expired-only account is not a member): %+v", len(got), got)
		}
		m := byUser(got)
		want := map[access.UserID]struct{ role, manual, synced access.Role }{
			owner:         {access.RoleOwner, access.RoleOwner, ""},
			admin:         {access.RoleAdmin, access.RoleAdmin, ""},
			manualOnly:    {access.RoleMember, access.RoleMember, ""},
			syncedOnly:    {access.RoleAdmin, "", access.RoleAdmin},
			both:          {access.RoleAdmin, access.RoleReader, access.RoleAdmin},
			manualExpired: {access.RoleMember, access.RoleMember, ""},
		}
		for u, w := range want {
			x, ok := m[u]
			if !ok {
				t.Fatalf("%s is missing", u)
			}
			if x.Role != w.role || x.ManualRole != w.manual || x.SyncedRole != w.synced {
				t.Fatalf("%s = %+v, want %+v", u, x, w)
			}
			if x.Current != (u == actor) {
				t.Fatalf("Current of %s = %v for actor %s", u, x.Current, actor)
			}
		}
		if x := m[both]; len(x.Sources()) != 2 || x.Sources()[0] != SourceManual || x.Sources()[1] != SourceSynced {
			t.Fatalf("sources of a member with both rows = %v", x.Sources())
		}
		if x := m[syncedOnly]; len(x.Sources()) != 1 || x.Sources()[0] != SourceSynced {
			t.Fatalf("sources of a synchronized-only member = %v", x.Sources())
		}
		if x := m[manualExpired]; len(x.Sources()) != 1 || x.Sources()[0] != SourceManual {
			t.Fatalf("an expired synchronized row is not a source: %v", x.Sources())
		}
		// Deterministic order: strongest effective role first, then account id.
		if !sort.SliceIsSorted(got, func(i, j int) bool {
			if ri, rj := rank(got[i].Role), rank(got[j].Role); ri != rj {
				return ri > rj
			}
			return got[i].UserID.String() < got[j].UserID.String()
		}) {
			t.Fatalf("members are not ordered by role then id: %+v", got)
		}
	}
}

func rank(r access.Role) int {
	switch r {
	case access.RoleOwner:
		return 4
	case access.RoleAdmin:
		return 3
	case access.RoleMember:
		return 2
	}
	return 1
}

func TestListIsReservedToEffectiveOwnersAndAdmins(t *testing.T) {
	svc, f := newSyncService(t)
	ctx := context.Background()
	owner, _ := f.user()
	g := f.group(owner)
	admin, _ := f.user()
	member, _ := f.user()
	reader, _ := f.user()
	syncedReader, _ := f.user()
	syncedAdmin, _ := f.user()
	expiredAdmin, _ := f.user()
	outsider, personal := f.user()
	f.member(g, admin, access.RoleAdmin)
	f.member(g, member, access.RoleMember)
	f.member(g, reader, access.RoleReader)
	f.synced(g, syncedReader, access.RoleReader, live)
	f.synced(g, syncedAdmin, access.RoleAdmin, live)
	f.synced(g, expiredAdmin, access.RoleAdmin, -time.Minute)
	archived := f.group(owner)
	f.archive(archived)
	missing := mustTenant(t, newUUID())

	for _, c := range []struct {
		name   string
		actor  access.UserID
		tenant tenant.ID
		want   access.Reason // "" means allowed
	}{
		{"owner", owner, g, ""},
		{"admin", admin, g, ""},
		{"synchronized admin", syncedAdmin, g, ""},
		{"member", member, g, access.ReasonRoleNotPermitted},
		{"reader", reader, g, access.ReasonRoleNotPermitted},
		{"synchronized reader", syncedReader, g, access.ReasonRoleNotPermitted},
		{"expired synchronized admin", expiredAdmin, g, access.ReasonNotMember},
		{"non-member", outsider, g, access.ReasonNotMember},
		{"unknown group", owner, missing, access.ReasonNotMember},
		{"personal tenant, even by its owner", outsider, personal, access.ReasonPersonalUnsupported},
		{"archived group, even by its owner", owner, archived, access.ReasonTenantArchived},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := svc.List(ctx, c.actor, c.tenant)
			if c.want == "" {
				if err != nil || len(got) == 0 {
					t.Fatalf("List = %v, %v", got, err)
				}
				return
			}
			if got != nil {
				t.Fatalf("a refusal must not return members: %+v", got)
			}
			if !errors.Is(err, ErrForbidden) {
				t.Fatalf("want ErrForbidden, got %v", err)
			}
			if r := reasonOf(t, err); r != c.want {
				t.Fatalf("reason = %q, want %q", r, c.want)
			}
		})
	}
}

// Without GroupSync, the list is the manual memberships only and works on the
// schema of #10 alone: no migration 0011 is needed.
func TestListWithoutGroupSyncIsManualOnly(t *testing.T) {
	ctx := context.Background()
	t.Run("without migration 0011", func(t *testing.T) {
		svc, f := newService(t, active)
		owner, _ := f.user()
		m, _ := f.user()
		g := f.group(owner)
		f.member(g, m, access.RoleReader)
		got, err := svc.List(ctx, owner, g)
		if err != nil || len(got) != 2 {
			t.Fatalf("List = %+v, %v", got, err)
		}
		x := byUser(got)[m]
		if x.Role != access.RoleReader || x.ManualRole != access.RoleReader || x.SyncedRole != "" || x.Current {
			t.Fatalf("member = %+v", x)
		}
	})
	t.Run("synchronized rows are ignored when the option is off", func(t *testing.T) {
		db := testDBSync(t, 5)
		svc, err := NewService(db, active, provision.PolicyBoth)
		if err != nil {
			t.Fatal(err)
		}
		f := fixture{t: t, db: db}
		owner, _ := f.user()
		s, _ := f.user()
		g := f.group(owner)
		f.synced(g, s, access.RoleAdmin, live)
		got, err := svc.List(ctx, owner, g)
		if err != nil || len(got) != 1 || got[0].UserID != owner {
			t.Fatalf("List = %+v, %v", got, err)
		}
		if _, err := svc.List(ctx, s, g); reasonOf(t, err) != access.ReasonNotMember {
			t.Fatalf("a synchronized admin is no member without GroupSync: %v", err)
		}
	})
}

func TestListPersonalPolicyIsClosedBeforeTheDatabase(t *testing.T) {
	db := testDB(t, 1)
	svc, err := NewService(db, FailClosedArchive, provision.PolicyPersonal)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := svc.List(context.Background(), mustUser(t, newUUID()), mustTenant(t, newUUID())); reasonOf(t, err) != ReasonGroupsDisabled {
		t.Fatalf("the personal policy refuses before any database access: %v", err)
	}
}

// A list is a consistent read without row lock: it neither waits for a
// membership change in progress nor holds one up.
func TestListDoesNotWaitForTheTenantLock(t *testing.T) {
	svc, f := newSyncService(t)
	owner, _ := f.user()
	g := f.group(owner)

	tx, err := f.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, _, err := lockTenant(context.Background(), tx, g); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := svc.List(ctx, owner, g)
	if err != nil || len(got) != 1 {
		t.Fatalf("List while a membership change holds the tenant lock = %+v, %v", got, err)
	}
}

func TestListFailsClosed(t *testing.T) {
	svc, f := newService(t, ArchiveGuardFunc(func(context.Context, DBTX, tenant.ID) (bool, error) {
		return false, errors.New("archive state unknown")
	}))
	owner, _ := f.user()
	g := f.group(owner)
	got, err := svc.List(context.Background(), owner, g)
	if !errors.Is(err, ErrUnavailable) || got != nil {
		t.Fatalf("an unknown archive state is ErrUnavailable with no data: %v %v", got, err)
	}
	if strings.Contains(err.Error(), "archive state unknown") {
		t.Fatal("the cause must not be part of the message")
	}
}

// Refusals of the access core are traced like the mutations; a successful read
// is not a mutation and writes nothing to the journal.
func TestListJournalTracesRefusalsOnly(t *testing.T) {
	j := &fakeJournal{}
	svc, f := newSyncService(t, WithJournal(j))
	ctx := context.Background()
	owner, _ := f.user()
	reader, _ := f.user()
	outsider, _ := f.user()
	g := f.group(owner)
	f.member(g, reader, access.RoleReader)

	if _, err := svc.List(ctx, owner, g); err != nil {
		t.Fatal(err)
	}
	if a, d := j.counts(); a != 0 || d != 0 {
		t.Fatalf("a successful list is not journaled: %d allowed, %d denied", a, d)
	}
	if _, err := svc.List(ctx, reader, g); reasonOf(t, err) != access.ReasonRoleNotPermitted {
		t.Fatalf("reader: %v", err)
	}
	if _, err := svc.List(ctx, outsider, g); reasonOf(t, err) != access.ReasonNotMember {
		t.Fatalf("outsider: %v", err)
	}
	if _, err := svc.List(ctx, owner, mustTenant(t, newUUID())); err == nil {
		t.Fatal("unknown tenant")
	}
	if len(j.denied) != 2 {
		t.Fatalf("denied entries = %+v: refusals by an existing tenant, none for an unknown tenant", j.denied)
	}
	for i, want := range []struct {
		actor  access.UserID
		reason access.Reason
	}{{reader, access.ReasonRoleNotPermitted}, {outsider, access.ReasonNotMember}} {
		e := j.denied[i]
		if e.Actor != want.actor || e.Tenant != g || e.Action != access.ActionMembershipList || e.Reason != want.reason ||
			e.Target.String() != "" || e.PreviousRole != "" || e.NewRole != "" || !correlationShape.MatchString(e.Correlation) {
			t.Fatalf("entry %d = %+v", i, e)
		}
	}
}

// ---- HTTP --------------------------------------------------------------

func newSyncAPI(t *testing.T, auth Authenticator) (api, fixture) {
	t.Helper()
	svc, f := newSyncService(t)
	h, err := NewHandler(svc, auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	return api{t: t, h: h}, f
}

type listBody struct {
	TenantID string `json:"tenant_id"`
	Members  []struct {
		UserID     string   `json:"user_id"`
		Role       string   `json:"role"`
		ManualRole *string  `json:"manual_role"`
		SyncedRole *string  `json:"synced_role"`
		Sources    []string `json:"sources"`
		Current    bool     `json:"current"`
	} `json:"members"`
}

func TestListHTTP(t *testing.T) {
	var current access.UserID
	a, f := newSyncAPI(t, authFunc(func(*http.Request) (access.UserID, error) { return current, nil }))
	owner, _ := f.user()
	syncedOnly, _ := f.user()
	both, _ := f.user()
	g := f.group(owner)
	f.synced(g, syncedOnly, access.RoleMember, live)
	f.member(g, both, access.RoleReader)
	f.synced(g, both, access.RoleAdmin, live)
	current = owner
	path := "/v1/tenants/" + g.String() + "/members"

	res := a.do("GET", path, "")
	if res.status != 200 || res.header.Get("Content-Type") != "application/json" || res.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("list: %d %v %s", res.status, res.header, res.body)
	}
	dec := json.NewDecoder(strings.NewReader(res.body))
	dec.DisallowUnknownFields()
	var body listBody
	if err := dec.Decode(&body); err != nil {
		t.Fatalf("the body has fields outside the contract: %v\n%s", err, res.body)
	}
	if body.TenantID != g.String() || len(body.Members) != 3 {
		t.Fatalf("body = %+v", body)
	}
	for _, m := range body.Members {
		switch m.UserID {
		case owner.String():
			if m.Role != "owner" || m.ManualRole == nil || *m.ManualRole != "owner" || m.SyncedRole != nil || !m.Current ||
				len(m.Sources) != 1 || m.Sources[0] != "manual" {
				t.Fatalf("owner = %+v", m)
			}
		case syncedOnly.String():
			if m.Role != "member" || m.ManualRole != nil || m.SyncedRole == nil || *m.SyncedRole != "member" || m.Current ||
				len(m.Sources) != 1 || m.Sources[0] != "synced" {
				t.Fatalf("synced = %+v", m)
			}
		case both.String():
			if m.Role != "admin" || *m.ManualRole != "reader" || *m.SyncedRole != "admin" || m.Current ||
				len(m.Sources) != 2 || m.Sources[0] != "manual" || m.Sources[1] != "synced" {
				t.Fatalf("both = %+v", m)
			}
		default:
			t.Fatalf("unexpected account %s", m.UserID)
		}
	}
	// The explicit nulls are part of the shape, and nothing identifies an
	// account but its opaque gateway id.
	if !strings.Contains(res.body, `"synced_role":null`) || !strings.Contains(res.body, `"manual_role":null`) {
		t.Fatalf("absent provenance is an explicit null: %s", res.body)
	}
	for _, leak := range []string{testIssuer, "sub-", "@", "email", "subject", "issuer", "expires", "secret", "token"} {
		if strings.Contains(strings.ToLower(res.body), leak) {
			t.Fatalf("the list leaks %q: %s", leak, res.body)
		}
	}
}

func TestListHTTPRefusalsAreIndistinguishable(t *testing.T) {
	var current access.UserID
	a, f := newSyncAPI(t, authFunc(func(*http.Request) (access.UserID, error) { return current, nil }))
	owner, _ := f.user()
	reader, _ := f.user()
	outsider, personal := f.user()
	g := f.group(owner)
	f.member(g, reader, access.RoleReader)
	archived := f.group(owner)
	f.archive(archived)

	strip := func(r result) string {
		var m map[string]any
		if err := json.Unmarshal([]byte(r.body), &m); err != nil {
			t.Fatal(err)
		}
		delete(m, "request_id")
		b, _ := json.Marshal(m)
		return string(b)
	}
	list := func(u access.UserID, tid string) result {
		current = u
		return a.do("GET", "/v1/tenants/"+tid+"/members", "")
	}
	ref := list(outsider, g.String())
	if ref.status != 403 || ref.code(t) != "forbidden" {
		t.Fatalf("outsider: %d %s", ref.status, ref.body)
	}
	for name, res := range map[string]result{
		"reader":           list(reader, g.String()),
		"unknown group":    list(owner, newUUID()),
		"personal tenant":  list(outsider, personal.String()),
		"archived group":   list(owner, archived.String()),
		"other's personal": list(owner, personal.String()),
		"another outsider": list(reader, archived.String()),
	} {
		if res.status != 403 || strip(res) != strip(ref) {
			t.Fatalf("%s: %d %s, want the same refusal as %s", name, res.status, res.body, ref.body)
		}
	}
}

func TestListHTTPEdges(t *testing.T) {
	var current *access.UserID
	a, f := newSyncAPI(t, authFunc(func(*http.Request) (access.UserID, error) {
		if current == nil {
			return access.UserID{}, ErrUnauthenticated
		}
		return *current, nil
	}))
	owner, _ := f.user()
	g := f.group(owner)
	path := "/v1/tenants/" + g.String() + "/members"

	if res := a.do("GET", path, ""); res.status != 401 || res.code(t) != "unauthenticated" {
		t.Fatalf("no session: %d %s", res.status, res.body)
	}
	current = &owner
	if res := a.do("GET", "/v1/tenants/not-a-uuid/members", ""); res.status != 400 || res.code(t) != "invalid_tenant" {
		t.Fatalf("bad tenant: %d %s", res.status, res.body)
	}
	// An account in the query string is not an actor and not a filter.
	if res := a.do("GET", path+"?user_id="+owner.String()+"&tenant_id="+newUUID(), "", "X-User", newUUID()); res.status != 200 {
		t.Fatalf("query and headers are ignored: %d %s", res.status, res.body)
	}
	res := a.do("PUT", path, "")
	if res.status != 405 || res.code(t) != "method_not_allowed" {
		t.Fatalf("method: %d %s", res.status, res.body)
	}
	for _, m := range []string{"GET", "POST"} {
		if !strings.Contains(res.header.Get("Allow"), m) {
			t.Fatalf("Allow = %q, want %s", res.header.Get("Allow"), m)
		}
	}
}

func TestHandlerMapsSynchronizedMembershipTo409(t *testing.T) {
	var current access.UserID
	a, f := newSyncAPI(t, authFunc(func(*http.Request) (access.UserID, error) { return current, nil }))
	owner, _ := f.user()
	target, _ := f.user()
	g := f.group(owner)
	f.synced(g, target, access.RoleMember, live)
	current = owner

	res := a.do("PATCH", "/v1/tenants/"+g.String()+"/members/"+target.String(), `{"role":"reader"}`)
	if res.status != 409 || res.code(t) != "synced_membership" {
		t.Fatalf("change role: %d %s", res.status, res.body)
	}
	if res = a.do("DELETE", "/v1/tenants/"+g.String()+"/members/"+target.String(), ""); res.status != 409 || res.code(t) != "synced_membership" {
		t.Fatalf("remove: %d %s", res.status, res.body)
	}
	if res = a.do("POST", "/v1/tenants/"+g.String()+"/ownership-transfer", `{"user_id":"`+target.String()+`"}`); res.status != 409 || res.code(t) != "synced_membership" {
		t.Fatalf("transfer: %d %s", res.status, res.body)
	}
	if f.syncedRole(g, target) != access.RoleMember || f.roleOf(g, target) != "" {
		t.Fatal("nothing may change")
	}
}

// ---- Mounting ----------------------------------------------------------

func TestNewPostgresHandlerGroupSyncNeedsMigration0011(t *testing.T) {
	// 0011 missing: a mount asked to honour synchronized memberships must not
	// start and silently ignore them.
	db := testDB(t, 2)
	if _, err := NewPostgresHandler(Config{DB: db, Sessions: sessions{}, Policy: provision.PolicyBoth, GroupSync: true}); err == nil {
		t.Fatal("GroupSync without migration 0011 must be refused")
	}
	if _, err := NewPostgresHandler(Config{DB: db, Sessions: sessions{}, Policy: provision.PolicyBoth}); err != nil {
		t.Fatalf("without GroupSync the schema of #10 is enough: %v", err)
	}
	db = testDBSync(t, 2)
	if _, err := NewPostgresHandler(Config{DB: db, Sessions: sessions{}, Policy: provision.PolicyBoth, GroupSync: true}); err != nil {
		t.Fatalf("GroupSync with migration 0011: %v", err)
	}
}

func TestPostgresHandlerGroupSyncFromTheSessionIdentity(t *testing.T) {
	db := testDBSync(t, 10)
	f := fixture{t: t, db: db}
	var cur httpapi.Identity
	h, err := NewPostgresHandler(Config{DB: db, Sessions: sessionAs{current: &cur}, Policy: provision.PolicyBoth, GroupSync: true})
	if err != nil {
		t.Fatal(err)
	}
	a := api{t: t, h: h}
	owner, _ := f.user()
	syncedAdmin, _ := f.user()
	cand, _ := f.user()
	g := f.realGroup(owner)
	f.synced(g, syncedAdmin, access.RoleAdmin, live)
	base := "/v1/tenants/" + g.String()

	cur = identityOf(syncedAdmin)
	if res := a.do("GET", base+"/members", ""); res.status != 200 || !strings.Contains(res.body, syncedAdmin.String()) {
		t.Fatalf("the session of a synchronized admin lists the group: %d %s", res.status, res.body)
	}
	if res := a.do("POST", base+"/members", `{"user_id":"`+cand.String()+`","role":"member"}`); res.status != 201 {
		t.Fatalf("a synchronized admin adds a member: %d %s", res.status, res.body)
	}
	cur = identityOf(cand)
	if res := a.do("GET", base+"/members", ""); res.status != 403 {
		t.Fatalf("a member cannot list: %d %s", res.status, res.body)
	}
}
