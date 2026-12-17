package memberships

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
)

// session is the test double of the server-side session: the account it holds
// is the only identity the handler may use.
type session struct{ actor *access.UserID }

func (s session) Authenticate(*http.Request) (access.UserID, error) {
	if s.actor == nil {
		return access.UserID{}, ErrUnauthenticated
	}
	return *s.actor, nil
}

type authFunc func(*http.Request) (access.UserID, error)

func (f authFunc) Authenticate(r *http.Request) (access.UserID, error) { return f(r) }

type api struct {
	t *testing.T
	h http.Handler
}

func newAPI(t *testing.T, guard ArchiveGuard, auth Authenticator) (api, *Service, fixture) {
	t.Helper()
	svc, f := newService(t, guard)
	h, err := NewHandler(svc, auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	return api{t: t, h: h}, svc, f
}

type result struct {
	status int
	header http.Header
	body   string
}

func (a api) do(method, path, body string, hdr ...string) result {
	a.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	a.h.ServeHTTP(w, r)
	return result{w.Code, w.Header(), w.Body.String()}
}

func (r result) code(t *testing.T) string {
	t.Helper()
	var p struct {
		Code      string `json:"code"`
		Status    int    `json:"status"`
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(r.body), &p); err != nil {
		t.Fatalf("not a problem body: %q", r.body)
	}
	if p.Status != r.status || p.RequestID == "" || r.header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("malformed problem: %+v %q", p, r.header.Get("Content-Type"))
	}
	return p.Code
}

func asActor(u access.UserID) Authenticator { return session{actor: &u} }

func TestHandlerEndToEnd(t *testing.T) {
	var current access.UserID
	auth := authFunc(func(*http.Request) (access.UserID, error) { return current, nil })
	a, _, f := newAPI(t, active, auth)

	owner, _ := f.user()
	admin, _ := f.user()
	member, memberPersonal := f.user()
	cand, _ := f.user()
	g := f.group(owner)
	base := "/v1/tenants/" + g.String()
	as := func(u access.UserID) { current = u }

	// add
	as(owner)
	res := a.do("POST", base+"/members", `{"user_id":"`+admin.String()+`","role":"admin"}`)
	if res.status != 201 || !strings.Contains(res.body, `"role":"admin"`) || f.roleOf(g, admin) != access.RoleAdmin {
		t.Fatalf("add: %d %s", res.status, res.body)
	}
	as(admin)
	if res = a.do("POST", base+"/members", `{"user_id":"`+member.String()+`","role":"member"}`); res.status != 201 {
		t.Fatalf("admin add: %d %s", res.status, res.body)
	}
	// change role
	if res = a.do("PATCH", base+"/members/"+member.String(), `{"role":"reader"}`); res.status != 200 || f.roleOf(g, member) != access.RoleReader {
		t.Fatalf("patch: %d %s", res.status, res.body)
	}
	// the member leaves: 204, group access cut, personal tenant kept
	as(member)
	if res = a.do("POST", base+"/leave", ""); res.status != 204 || res.body != "" {
		t.Fatalf("leave: %d %s", res.status, res.body)
	}
	if f.roleOf(g, member) != "" || f.roleOf(memberPersonal, member) != access.RoleOwner {
		t.Fatal("leave must cut the group and keep the personal tenant")
	}
	if res = a.do("POST", base+"/leave", ""); res.status != 403 {
		t.Fatalf("second leave: %d", res.status)
	}
	// remove
	as(owner)
	if res = a.do("POST", base+"/members", `{"user_id":"`+cand.String()+`","role":"reader"}`); res.status != 201 {
		t.Fatalf("add cand: %d %s", res.status, res.body)
	}
	if res = a.do("DELETE", base+"/members/"+cand.String(), ""); res.status != 204 || f.roleOf(g, cand) != "" {
		t.Fatalf("remove: %d %s", res.status, res.body)
	}
	// the owner cannot leave, must transfer
	if res = a.do("POST", base+"/leave", ""); res.status != 409 || res.code(t) != "owner_must_transfer" {
		t.Fatalf("owner leave: %d %s", res.status, res.body)
	}
	// transfer
	res = a.do("POST", base+"/ownership-transfer", `{"user_id":"`+admin.String()+`"}`)
	if res.status != 200 || !strings.Contains(res.body, `"former_owner_role":"admin"`) {
		t.Fatalf("transfer: %d %s", res.status, res.body)
	}
	if f.roleOf(g, admin) != access.RoleOwner || f.roleOf(g, owner) != access.RoleAdmin || f.owners(g) != 1 {
		t.Fatal("transfer not applied")
	}
}

func TestHandlerAuthentication(t *testing.T) {
	t.Run("no session is 401 with the login challenge, and nothing is read", func(t *testing.T) {
		a, _, f := newAPI(t, active, session{})
		owner, _ := f.user()
		g := f.group(owner)
		res := a.do("POST", "/v1/tenants/"+g.String()+"/leave", "")
		if res.status != 401 || res.code(t) != "unauthenticated" || res.header.Get("WWW-Authenticate") == "" {
			t.Fatalf("%d %s", res.status, res.body)
		}
	})
	t.Run("an authenticator failure is 503", func(t *testing.T) {
		a, _, f := newAPI(t, active, authFunc(func(*http.Request) (access.UserID, error) {
			return access.UserID{}, errors.New("session store down")
		}))
		owner, _ := f.user()
		g := f.group(owner)
		res := a.do("POST", "/v1/tenants/"+g.String()+"/leave", "")
		if res.status != 503 || res.code(t) != "unavailable" {
			t.Fatalf("%d %s", res.status, res.body)
		}
	})
}

// The acting account is the session's. Nothing a browser sends can replace it
// or the tenant.
func TestHandlerTakesIdentityFromTheSessionOnly(t *testing.T) {
	member, owner := access.UserID{}, access.UserID{}
	a, _, f := newAPI(t, active, authFunc(func(*http.Request) (access.UserID, error) { return member, nil }))
	owner, _ = f.user()
	member, _ = f.user()
	cand, _ := f.user()
	g := f.group(owner)
	f.member(g, member, access.RoleMember)
	base := "/v1/tenants/" + g.String()

	spoof := []string{
		"X-User-Id", owner.String(), "X-Forwarded-User", owner.String(), "X-Actor", owner.String(),
		"X-Tenant-Id", newUUID(), "Authorization", "Bearer " + owner.String(),
	}
	if res := a.do("POST", base+"/members", `{"user_id":"`+cand.String()+`","role":"reader"}`, spoof...); res.status != 403 {
		t.Fatalf("headers must not change the actor: %d %s", res.status, res.body)
	}
	for _, body := range []string{
		`{"user_id":"` + cand.String() + `","role":"reader","actor":"` + owner.String() + `"}`,
		`{"user_id":"` + cand.String() + `","role":"reader","tenant_id":"` + g.String() + `"}`,
		`{"user_id":"` + cand.String() + `","role":"reader","issuer":"x","subject":"y"}`,
	} {
		if res := a.do("POST", base+"/members", body); res.status != 400 || res.code(t) != "invalid_body" {
			t.Fatalf("a body naming an identity is refused: %d %s", res.status, res.body)
		}
	}
	// Self promotion through the API.
	if res := a.do("PATCH", base+"/members/"+member.String(), `{"role":"admin"}`); res.status != 403 {
		t.Fatalf("self promotion: %d", res.status)
	}
	if res := a.do("POST", base+"/ownership-transfer", `{"user_id":"`+member.String()+`"}`); res.status != 403 {
		t.Fatalf("self transfer: %d", res.status)
	}
	if f.roleOf(g, member) != access.RoleMember || f.roleOf(g, cand) != "" {
		t.Fatal("nothing may be written")
	}
}

func TestHandlerRejectsMalformedRequests(t *testing.T) {
	owner := access.UserID{}
	a, _, f := newAPI(t, active, authFunc(func(*http.Request) (access.UserID, error) { return owner, nil }))
	owner, _ = f.user()
	cand, _ := f.user()
	g := f.group(owner)
	base := "/v1/tenants/" + g.String()
	ok := `{"user_id":"` + cand.String() + `","role":"reader"}`

	cases := []struct {
		name         string
		method, path string
		body         string
		hdr          []string
		status       int
		code         string
	}{
		{"tenant not a uuid", "POST", "/v1/tenants/not-a-uuid/members", ok, nil, 400, "invalid_tenant"},
		{"uppercase tenant", "POST", "/v1/tenants/" + strings.ToUpper(g.String()) + "/leave", "", nil, 400, "invalid_tenant"},
		{"nil tenant", "POST", "/v1/tenants/00000000-0000-0000-0000-000000000000/leave", "", nil, 400, "invalid_tenant"},
		{"user not a uuid", "DELETE", base + "/members/alice@example.test", "", nil, 400, "invalid_user"},
		{"body user not a uuid", "POST", base + "/members", `{"user_id":"alice@example.test","role":"reader"}`, nil, 400, "invalid_user"},
		{"unknown role", "POST", base + "/members", `{"user_id":"` + cand.String() + `","role":"root"}`, nil, 400, "invalid_role"},
		{"empty body", "POST", base + "/members", "", nil, 415, "unsupported_media_type"},
		{"wrong content type", "POST", base + "/members", ok, []string{"Content-Type", "text/plain"}, 415, "unsupported_media_type"},
		{"trailing data", "POST", base + "/members", ok + `{}`, nil, 400, "invalid_body"},
		{"not json", "PATCH", base + "/members/" + cand.String(), `nope`, nil, 400, "invalid_body"},
		{"huge body", "POST", base + "/members", `{"user_id":"` + strings.Repeat("a", 4096) + `"}`, nil, 413, "payload_too_large"},
		{"wrong method", "PUT", base + "/members", "", nil, 405, "method_not_allowed"},
		{"unknown route", "GET", "/v1/tenants/" + g.String() + "/nothing", "", nil, 404, "not_found"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := a.do(c.method, c.path, c.body, c.hdr...)
			if res.status != c.status || res.code(t) != c.code {
				t.Fatalf("got %d %s, want %d %s", res.status, res.body, c.status, c.code)
			}
		})
	}
	if f.members(g) != 1 {
		t.Fatal("malformed requests write nothing")
	}
}

func TestHandlerRefusalsDoNotRevealWhyOrWhether(t *testing.T) {
	var current access.UserID
	a, _, f := newAPI(t, active, authFunc(func(*http.Request) (access.UserID, error) { return current, nil }))
	ownerB, _ := f.user()
	outsider, _ := f.user()
	gB := f.group(ownerB)
	current = outsider

	missing := a.do("POST", "/v1/tenants/"+newUUID()+"/leave", "")
	foreign := a.do("POST", "/v1/tenants/"+gB.String()+"/leave", "")
	if missing.status != 403 || foreign.status != 403 || missing.code(t) != "forbidden" || foreign.code(t) != "forbidden" {
		t.Fatalf("%d %s / %d %s", missing.status, missing.body, foreign.status, foreign.body)
	}
	strip := func(s string) string { // the request id is the only difference
		var m map[string]any
		_ = json.Unmarshal([]byte(s), &m)
		delete(m, "request_id")
		b, _ := json.Marshal(m)
		return string(b)
	}
	if strip(missing.body) != strip(foreign.body) {
		t.Fatal("a missing tenant and a tenant the caller is not in must be indistinguishable")
	}
	for _, leak := range []string{"not_member", "archived", "role_not_permitted", "personal"} {
		if strings.Contains(foreign.body, leak) {
			t.Fatalf("the decision reason must stay in the log: %s", foreign.body)
		}
	}
}

func TestHandlerOutcomes(t *testing.T) {
	var current access.UserID
	auth := authFunc(func(*http.Request) (access.UserID, error) { return current, nil })

	t.Run("unknown account to add is 404 for a manager", func(t *testing.T) {
		a, _, f := newAPI(t, active, auth)
		owner, _ := f.user()
		g := f.group(owner)
		current = owner
		res := a.do("POST", "/v1/tenants/"+g.String()+"/members", `{"user_id":"`+newUUID()+`","role":"reader"}`)
		if res.status != 404 || res.code(t) != "not_found" {
			t.Fatalf("%d %s", res.status, res.body)
		}
	})
	t.Run("an unwired archive guard is a 503 and writes nothing", func(t *testing.T) {
		a, _, f := newAPI(t, FailClosedArchive, auth)
		owner, _ := f.user()
		cand, _ := f.user()
		g := f.group(owner)
		current = owner
		res := a.do("POST", "/v1/tenants/"+g.String()+"/members", `{"user_id":"`+cand.String()+`","role":"reader"}`)
		if res.status != 503 || res.code(t) != "unavailable" || f.members(g) != 1 {
			t.Fatalf("%d %s", res.status, res.body)
		}
	})
	t.Run("a database failure is a 503", func(t *testing.T) {
		a, svc, f := newAPI(t, active, auth)
		owner, _ := f.user()
		g := f.group(owner)
		current = owner
		_ = svc.db.Close()
		res := a.do("DELETE", "/v1/tenants/"+g.String()+"/members/"+newUUID(), "")
		if res.status != 503 || res.code(t) != "unavailable" {
			t.Fatalf("%d %s", res.status, res.body)
		}
	})
	t.Run("an archived group can be left but not changed", func(t *testing.T) {
		a, _, f := newAPI(t, active, auth)
		owner, _ := f.user()
		m, _ := f.user()
		cand, _ := f.user()
		g := f.group(owner)
		f.member(g, m, access.RoleMember)
		f.archive(g)
		current = owner
		if res := a.do("POST", "/v1/tenants/"+g.String()+"/members", `{"user_id":"`+cand.String()+`","role":"reader"}`); res.status != 403 {
			t.Fatalf("add in archived group: %d", res.status)
		}
		current = m
		if res := a.do("POST", "/v1/tenants/"+g.String()+"/leave", ""); res.status != 204 {
			t.Fatalf("leave archived group: %d", res.status)
		}
	})
}

func TestNewHandlerRequiresItsDependencies(t *testing.T) {
	svc, _ := newService(t, active)
	if _, err := NewHandler(nil, session{}, nil); err == nil {
		t.Fatal("nil service")
	}
	if _, err := NewHandler(svc, nil, nil); err == nil {
		t.Fatal("nil authenticator")
	}
}
