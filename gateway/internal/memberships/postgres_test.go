package memberships

import (
	"net/http"
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
)

// sessionAs is a session layer holding one identity, switchable by the test.
type sessionAs struct{ current *httpapi.Identity }

func (s sessionAs) Authenticate(*http.Request) (httpapi.Identity, error) {
	if *s.current == (httpapi.Identity{}) {
		return httpapi.Identity{}, httpapi.ErrUnauthenticated
	}
	return *s.current, nil
}

// newMounted builds the handler the way the orchestrator will: from a pool, the
// session authenticator, and the account policy only.
func newMounted(t *testing.T, policy provision.Policy) (api, fixture, *httpapi.Identity) {
	t.Helper()
	db := testDB(t, 20)
	var who httpapi.Identity
	cur := &who
	h, err := NewPostgresHandler(Config{DB: db, Sessions: sessionAs{current: cur}, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	return api{t: t, h: h}, fixture{t: t, db: db}, cur
}

func TestNewPostgresHandlerRefusesAnIncompleteConfiguration(t *testing.T) {
	db := testDB(t, 2)
	ok := Config{DB: db, Sessions: sessions{}, Policy: provision.PolicyBoth}
	if _, err := NewPostgresHandler(ok); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"no database": func(c *Config) { c.DB = nil },
		"no sessions": func(c *Config) { c.Sessions = nil },
		"no policy":   func(c *Config) { c.Policy = "" },
		"bad policy":  func(c *Config) { c.Policy = "Both" },
	} {
		c := ok
		mutate(&c)
		if h, err := NewPostgresHandler(c); err == nil || h != nil {
			t.Fatalf("%s must be refused", name)
		}
	}
}

func TestPostgresHandlerLifecycleFromTheSessionIdentity(t *testing.T) {
	for _, policy := range []provision.Policy{provision.PolicyGroups, provision.PolicyBoth} {
		t.Run(string(policy), func(t *testing.T) {
			a, f, who := newMounted(t, policy)
			owner, ownerPersonal := f.user()
			heir, _ := f.user()
			g := f.realGroup(owner)
			base := "/v1/tenants/" + g.String()

			*who = identityOf(owner)
			if res := a.do("POST", base+"/members", `{"user_id":"`+heir.String()+`","role":"member"}`); res.status != 201 {
				t.Fatalf("add: %d %s", res.status, res.body)
			}
			if res := a.do("PATCH", base+"/members/"+heir.String(), `{"role":"admin"}`); res.status != 200 {
				t.Fatalf("change role: %d %s", res.status, res.body)
			}
			if res := a.do("POST", base+"/ownership-transfer", `{"user_id":"`+heir.String()+`"}`); res.status != 200 {
				t.Fatalf("transfer: %d %s", res.status, res.body)
			}
			if f.roleOf(g, heir) != access.RoleOwner || f.roleOf(g, owner) != access.RoleAdmin {
				t.Fatal("roles after transfer")
			}
			if res := a.do("POST", base+"/leave", ""); res.status != 204 {
				t.Fatalf("leave: %d %s", res.status, res.body)
			}
			if f.roleOf(g, owner) != "" || f.roleOf(ownerPersonal, owner) != access.RoleOwner {
				t.Fatal("leaving removes the group membership and keeps the personal tenant")
			}
			if f.owners(g) != 1 {
				t.Fatal("one owner remains")
			}
		})
	}
}

// The acting account is the one of the session, whatever the request says.
func TestPostgresHandlerIgnoresEveryRequestIdentity(t *testing.T) {
	a, f, who := newMounted(t, provision.PolicyBoth)
	owner, _ := f.user()
	outsider, _ := f.user()
	cand, _ := f.user()
	g := f.realGroup(owner)

	*who = identityOf(outsider)
	res := a.do("POST", "/v1/tenants/"+g.String()+"/members", `{"user_id":"`+cand.String()+`","role":"reader"}`,
		"X-User", owner.String(), "X-Forwarded-User", owner.String(), "Authorization", "Bearer "+owner.String())
	if res.status != 403 || res.code(t) != "forbidden" || f.roleOf(g, cand) != "" {
		t.Fatalf("an outsider session must not act as the owner: %d %s", res.status, res.body)
	}
	if res := a.do("POST", "/v1/tenants/"+g.String()+"/members", `{"user_id":"`+cand.String()+`","role":"reader","actor":"`+owner.String()+`"}`); res.status != 400 {
		t.Fatalf("an actor field in the body is a 400, got %d", res.status)
	}
}

func TestPostgresHandlerAuthenticationOutcomes(t *testing.T) {
	db := testDB(t, 4)
	f := fixture{t: t, db: db}
	owner, _ := f.user()
	g := f.realGroup(owner)
	path := "/v1/tenants/" + g.String() + "/leave"

	build := func(s httpapi.Authenticator) api {
		h, err := NewPostgresHandler(Config{DB: db, Sessions: s, Policy: provision.PolicyBoth})
		if err != nil {
			t.Fatal(err)
		}
		return api{t: t, h: h}
	}
	t.Run("no session is 401", func(t *testing.T) {
		res := build(sessions{err: httpapi.ErrUnauthenticated}).do("POST", path, "")
		if res.status != 401 || res.code(t) != "unauthenticated" || res.header.Get("WWW-Authenticate") == "" {
			t.Fatalf("%d %s", res.status, res.body)
		}
	})
	t.Run("a valid session without an account is 401", func(t *testing.T) {
		res := build(sessions{id: httpapi.Identity{Issuer: testIssuer, Subject: "nobody"}}).do("POST", path, "")
		if res.status != 401 {
			t.Fatalf("%d %s", res.status, res.body)
		}
	})
	t.Run("an unavailable session layer is 503", func(t *testing.T) {
		res := build(sessions{err: httpapi.ErrUnavailable}).do("POST", path, "")
		if res.status != 503 || res.code(t) != "unavailable" || f.roleOf(g, owner) != access.RoleOwner {
			t.Fatalf("%d %s", res.status, res.body)
		}
	})
}

// The personal policy closes the API: same refusal as any other forbidden
// request, after authentication, with nothing read or written.
func TestPostgresHandlerPersonalPolicyIsClosed(t *testing.T) {
	a, f, who := newMounted(t, provision.PolicyPersonal)
	owner, _ := f.user()
	member, _ := f.user()
	cand, _ := f.user()
	g := f.realGroup(owner)
	f.member(g, member, access.RoleMember)
	base := "/v1/tenants/" + g.String()

	calls := []struct{ method, path, body string }{
		{"POST", base + "/members", `{"user_id":"` + cand.String() + `","role":"reader"}`},
		{"PATCH", base + "/members/" + member.String(), `{"role":"reader"}`},
		{"DELETE", base + "/members/" + member.String(), ""},
		{"POST", base + "/leave", ""},
		{"POST", base + "/ownership-transfer", `{"user_id":"` + member.String() + `"}`},
	}
	ref := a.do("POST", "/v1/tenants/"+newUUID()+"/leave", "")
	if ref.status != 401 {
		t.Fatalf("unauthenticated callers still get a 401: %d", ref.status)
	}
	*who = identityOf(owner)
	for _, c := range calls {
		res := a.do(c.method, c.path, c.body)
		if res.status != 403 || res.code(t) != "forbidden" {
			t.Fatalf("%s %s: %d %s", c.method, c.path, res.status, res.body)
		}
	}
	if f.members(g) != 2 || f.roleOf(g, cand) != "" || f.roleOf(g, member) != access.RoleMember {
		t.Fatal("a closed policy writes nothing")
	}
}

func TestPostgresHandlerArchivedGroupOnTheRealColumn(t *testing.T) {
	a, f, who := newMounted(t, provision.PolicyBoth)
	owner, _ := f.user()
	member, memberPersonal := f.user()
	cand, _ := f.user()
	g := f.realGroup(owner)
	f.member(g, member, access.RoleMember)
	if err := f.realArchive(t.Context(), owner, g); err != nil {
		t.Fatal(err)
	}
	base := "/v1/tenants/" + g.String()

	*who = identityOf(owner)
	if res := a.do("POST", base+"/members", `{"user_id":"`+cand.String()+`","role":"reader"}`); res.status != 403 {
		t.Fatalf("add to an archived group: %d %s", res.status, res.body)
	}
	if res := a.do("POST", base+"/ownership-transfer", `{"user_id":"`+member.String()+`"}`); res.status != 403 {
		t.Fatalf("transfer in an archived group: %d %s", res.status, res.body)
	}
	*who = identityOf(member)
	if res := a.do("POST", base+"/leave", ""); res.status != 204 {
		t.Fatalf("leave an archived group: %d %s", res.status, res.body)
	}
	if f.roleOf(g, member) != "" || f.roleOf(memberPersonal, member) != access.RoleOwner {
		t.Fatal("leave keeps the personal tenant")
	}
}

func TestPatternsAreServedByTheHandler(t *testing.T) {
	a, _, _ := newMounted(t, provision.PolicyBoth)
	pats := Patterns()
	if len(pats) != 4 {
		t.Fatalf("patterns: %v", pats)
	}
	for _, p := range pats {
		path := strings.NewReplacer("{tenant_id}", newUUID(), "{user_id}", newUUID()).Replace(p)
		served := false
		for _, m := range []string{"POST", "PATCH", "DELETE"} {
			if res := a.do(m, path, ""); res.status == 401 { // reached auth: the route exists
				served = true
			}
		}
		if !served {
			t.Fatalf("pattern %s is not served by the handler", p)
		}
	}
}
