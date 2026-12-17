package spaces_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/spaces"
)

// stubAuth is the server side Authenticator: it ignores the request, so a test
// can prove that nothing the browser sends reaches the identity.
type stubAuth struct {
	id  httpapi.Identity
	err error
}

func (s stubAuth) Authenticate(*http.Request) (httpapi.Identity, error) { return s.id, s.err }

func asAccount(subject string) stubAuth {
	return stubAuth{id: httpapi.Identity{Issuer: testIssuer, Subject: subject}}
}

// unreachableDB is a pool that fails on first use. A response that does not
// depend on the database proves that the database was not reached.
func unreachableDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", "postgres://nobody:nothing@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func newHandler(t *testing.T, db *sql.DB, policy provision.Policy, auth httpapi.Authenticator) http.Handler {
	t.Helper()
	h, err := spaces.New(spaces.Config{Authenticator: auth, DB: db, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func do(h http.Handler, method, target string, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// space is the contract of one entry. The pointer tells an absent label (null)
// from an empty one.
type space struct {
	ID   string  `json:"id"`
	Kind string  `json:"kind"`
	Name *string `json:"name"`
	Role string  `json:"role"`
}

func str(s string) *string { return &s }

// decode reads a 200 body strictly: an extra field is a contract break.
func decode(t *testing.T, rec *httptest.ResponseRecorder) []space {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body %s", rec.Code, rec.Body)
	}
	dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	dec.DisallowUnknownFields()
	var body struct {
		Tenants []space `json:"tenants"`
	}
	if err := dec.Decode(&body); err != nil {
		t.Fatalf("decode %q: %v", rec.Body, err)
	}
	if body.Tenants == nil {
		t.Fatalf("tenants is not an array: %s", rec.Body)
	}
	return body.Tenants
}

func list(t *testing.T, h http.Handler) []space {
	t.Helper()
	return decode(t, do(h, http.MethodGet, spaces.Pattern))
}

func ids(ss []space) []string {
	out := []string{}
	for _, s := range ss {
		out = append(out, s.ID)
	}
	return out
}

func wantProblem(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d; body %s", rec.Code, status, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", ct)
	}
	var p httpapi.Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("problem body %q: %v", rec.Body, err)
	}
	if p.Code != code || p.Status != status || p.Title == "" || p.RequestID == "" {
		t.Errorf("problem = %+v, want code %q status %d with a title and a request id", p, code, status)
	}
}

// Requests that never reach PostgreSQL.

func TestNewRefusesIncompleteConfig(t *testing.T) {
	db := unreachableDB(t)
	auth := asAccount("a")
	for name, cfg := range map[string]spaces.Config{
		"no authenticator": {DB: db, Policy: provision.PolicyBoth},
		"no database":      {Authenticator: auth, Policy: provision.PolicyBoth},
		"no policy":        {Authenticator: auth, DB: db},
		"unknown policy":   {Authenticator: auth, DB: db, Policy: "all"},
	} {
		if h, err := spaces.New(cfg); err == nil || h != nil {
			t.Errorf("%s: New returned (%v, %v), want a refusal and no handler", name, h, err)
		}
	}
}

func TestUnauthenticatedIsRefusedBeforeAnyQuery(t *testing.T) {
	// Were the database reached, the answer would be 503.
	h := newHandler(t, unreachableDB(t), provision.PolicyBoth, stubAuth{err: httpapi.ErrUnauthenticated})
	rec := do(h, http.MethodGet, spaces.Pattern)
	wantProblem(t, rec, http.StatusUnauthorized, "unauthenticated")
	if got := rec.Header().Get("WWW-Authenticate"); got != `Session realm="canvas"` {
		t.Errorf("WWW-Authenticate = %q", got)
	}
}

func TestMalformedIdentityIsNotAnAccount(t *testing.T) {
	for _, id := range []httpapi.Identity{
		{Issuer: testIssuer},
		{Subject: "a"},
		{Issuer: testIssuer, Subject: "a\x00b"},
		{Issuer: testIssuer, Subject: "a\xffb"},
		{},
		{Issuer: "https://idp\x00", Subject: "a"},
		{Issuer: "\xc3\x28", Subject: "a"},
	} {
		h := newHandler(t, unreachableDB(t), provision.PolicyBoth, stubAuth{id: id})
		wantProblem(t, do(h, http.MethodGet, spaces.Pattern), http.StatusUnauthorized, "unauthenticated")
	}
}

func TestAuthenticatorFailureIsUnavailableWithoutDetail(t *testing.T) {
	cause := errors.New("session store at 10.1.2.3 exploded")
	h := newHandler(t, unreachableDB(t), provision.PolicyBoth, stubAuth{err: cause})
	rec := do(h, http.MethodGet, spaces.Pattern)
	wantProblem(t, rec, http.StatusServiceUnavailable, "unavailable")
	if strings.Contains(rec.Body.String(), "10.1.2.3") {
		t.Errorf("the cause of the failure reached the client: %s", rec.Body)
	}
}

func TestOnlyGetAndHeadOnTheExactPath(t *testing.T) {
	h := newHandler(t, unreachableDB(t), provision.PolicyBoth, asAccount("a"))
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		rec := do(h, m, spaces.Pattern)
		wantProblem(t, rec, http.StatusMethodNotAllowed, "method_not_allowed")
		if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
			t.Errorf("%s: Allow = %q, want GET, HEAD", m, got)
		}
	}
	for _, p := range []string{"/v1/tenants/", "/v1/tenants/x", "/v1/tenants/00000000-0000-4000-8000-000000000000/agents", "/v1"} {
		wantProblem(t, do(h, http.MethodGet, p), http.StatusNotFound, "not_found")
	}
}

func TestEveryResponseIsUncacheable(t *testing.T) {
	h := newHandler(t, unreachableDB(t), provision.PolicyBoth, stubAuth{err: httpapi.ErrUnauthenticated})
	for _, rec := range []*httptest.ResponseRecorder{
		do(h, http.MethodGet, spaces.Pattern),
		do(h, http.MethodPost, spaces.Pattern),
		do(h, http.MethodGet, "/v1/tenants/x"),
	} {
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("status %d: Cache-Control = %q, want no-store", rec.Code, got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("status %d: X-Content-Type-Options = %q", rec.Code, got)
		}
	}
}

func TestRequestIDOfTheRouterIsKept(t *testing.T) {
	h := newHandler(t, unreachableDB(t), provision.PolicyBoth, stubAuth{err: httpapi.ErrUnauthenticated})
	req := httptest.NewRequest(http.MethodGet, spaces.Pattern, nil)
	rec := httptest.NewRecorder()
	rec.Header().Set("X-Request-Id", "from-the-router")
	h.ServeHTTP(rec, req)
	var p httpapi.Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || p.RequestID != "from-the-router" {
		t.Errorf("request id = %q (%v), want the one the router set", p.RequestID, err)
	}
}

// Requests answered from PostgreSQL.

func TestListsOnlyTheSpacesOfTheAuthenticatedAccount(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, testIssuer, "alice")
	bob := e.user(t, testIssuer, "bob")
	alicePersonal := e.personal(t, alice, "")
	bobPersonal := e.personal(t, bob, "")
	shared := e.group(t, alice, "Plateforme")
	bobOnly := e.group(t, bob, "Finance")
	e.join(t, shared, bob, "reader")

	aliceView := list(t, newHandler(t, e.app, provision.PolicyBoth, asAccount("alice")))
	want := []space{
		{ID: alicePersonal, Kind: "personal", Name: nil, Role: "owner"},
		{ID: shared, Kind: "group", Name: str("Plateforme"), Role: "owner"},
	}
	if !reflect.DeepEqual(aliceView, want) {
		t.Errorf("alice = %+v, want %+v", aliceView, want)
	}

	bobView := list(t, newHandler(t, e.app, provision.PolicyBoth, asAccount("bob")))
	want = []space{
		{ID: bobPersonal, Kind: "personal", Name: nil, Role: "owner"},
		{ID: bobOnly, Kind: "group", Name: str("Finance"), Role: "owner"},
		{ID: shared, Kind: "group", Name: str("Plateforme"), Role: "reader"},
	}
	// Finance sorts before Plateforme.
	if !reflect.DeepEqual(bobView, want) {
		t.Errorf("bob = %+v, want %+v", bobView, want)
	}
}

func TestJSONContract(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, testIssuer, "alice")
	personal := e.personal(t, alice, "")
	// encoding/json escapes &, < and > by default, as package httpapi does.
	group := e.group(t, alice, `Équipe "R&D" <1>`)

	rec := do(newHandler(t, e.app, provision.PolicyBoth, asAccount("alice")), http.MethodGet, spaces.Pattern)
	want := `{"tenants":[` +
		`{"id":"` + personal + `","kind":"personal","name":null,"role":"owner"},` +
		`{"id":"` + group + `","kind":"group","name":"Équipe \"R\u0026D\" \u003c1\u003e","role":"owner"}` +
		"]}\n"
	if rec.Body.String() != want {
		t.Errorf("body = %q\nwant   %q", rec.Body, want)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
}

func TestNoMembershipIsAnEmptyArray(t *testing.T) {
	e := newEnv(t)
	e.user(t, testIssuer, "loner")
	someone := e.user(t, testIssuer, "someone")
	e.personal(t, someone, "")
	e.group(t, someone, "Prive")

	for name, subject := range map[string]string{"known account without membership": "loner", "unknown account": "ghost"} {
		rec := do(newHandler(t, e.app, provision.PolicyBoth, asAccount(subject)), http.MethodGet, spaces.Pattern)
		if got, want := rec.Body.String(), `{"tenants":[]}`+"\n"; rec.Code != http.StatusOK || got != want {
			t.Errorf("%s: %d %q, want 200 %q", name, rec.Code, got, want)
		}
	}
}

func TestPolicySelectsTheExposedKinds(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, testIssuer, "alice")
	personal := e.personal(t, alice, "")
	group := e.group(t, alice, "Equipe")

	for _, tc := range []struct {
		policy provision.Policy
		want   []string
	}{
		{provision.PolicyPersonal, []string{personal}},
		{provision.PolicyGroups, []string{group}},
		{provision.PolicyBoth, []string{personal, group}},
	} {
		got := ids(list(t, newHandler(t, e.app, tc.policy, asAccount("alice"))))
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("policy %s: got %v, want %v", tc.policy, got, tc.want)
		}
	}
}

func TestNameOfAHiddenKindIsNeverServed(t *testing.T) {
	e := newEnv(t)
	e.relaxNameRule(t)
	alice := e.user(t, testIssuer, "alice")
	e.personal(t, alice, "Secret personal label")
	e.group(t, alice, "Secret group label")

	only := func(p provision.Policy, hidden string) {
		rec := do(newHandler(t, e.app, p, asAccount("alice")), http.MethodGet, spaces.Pattern)
		if strings.Contains(rec.Body.String(), hidden) {
			t.Errorf("policy %s served %q: %s", p, hidden, rec.Body)
		}
	}
	only(provision.PolicyPersonal, "Secret group label")
	only(provision.PolicyGroups, "Secret personal label")
}

func TestPersonalLabelIsLeftToTheClient(t *testing.T) {
	e := newEnv(t)
	e.relaxNameRule(t)
	alice := e.user(t, testIssuer, "alice")
	e.personal(t, alice, "Whatever the database holds")

	got := list(t, newHandler(t, e.app, provision.PolicyPersonal, asAccount("alice")))
	if len(got) != 1 || got[0].Name != nil {
		t.Errorf("personal space = %+v, want a null name", got)
	}
}

func TestMembershipChangesShowOnTheNextRequest(t *testing.T) {
	e := newEnv(t)
	owner := e.user(t, testIssuer, "owner")
	carol := e.user(t, testIssuer, "carol")
	group := e.group(t, owner, "Projet")
	h := newHandler(t, e.app, provision.PolicyBoth, asAccount("carol"))

	if got := list(t, h); len(got) != 0 {
		t.Fatalf("before joining: %+v", got)
	}
	e.join(t, group, carol, "reader")
	if got := list(t, h); !reflect.DeepEqual(got, []space{{ID: group, Kind: "group", Name: str("Projet"), Role: "reader"}}) {
		t.Fatalf("after joining: %+v", got)
	}
	e.setRole(t, group, carol, "admin")
	if got := list(t, h); len(got) != 1 || got[0].Role != "admin" {
		t.Fatalf("after promotion: %+v", got)
	}
	e.leave(t, group, carol)
	rec := do(h, http.MethodGet, spaces.Pattern)
	if got := decode(t, rec); len(got) != 0 || strings.Contains(rec.Body.String(), "Projet") {
		t.Fatalf("after leaving: %s", rec.Body)
	}
}

func TestArchivedGroupIsHiddenAndItsNameNeverServed(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, testIssuer, "alice")
	personal := e.personal(t, alice, "")
	group := e.group(t, alice, "Ancien projet confidentiel")
	h := newHandler(t, e.app, provision.PolicyBoth, asAccount("alice"))

	if got := ids(list(t, h)); !reflect.DeepEqual(got, []string{personal, group}) {
		t.Fatalf("active: %v", got)
	}
	e.archive(t, group)
	rec := do(h, http.MethodGet, spaces.Pattern)
	if got := ids(decode(t, rec)); !reflect.DeepEqual(got, []string{personal}) {
		t.Fatalf("archived: %v", got)
	}
	if strings.Contains(rec.Body.String(), "confidentiel") || strings.Contains(rec.Body.String(), group) {
		t.Errorf("the archived group leaked: %s", rec.Body)
	}
	e.unarchive(t, group)
	if got := ids(list(t, h)); !reflect.DeepEqual(got, []string{personal, group}) {
		t.Errorf("unarchived: %v (no cache may hold the previous answer)", got)
	}
}

func TestRemovedMemberNeverSeesTheNameOfTheGroup(t *testing.T) {
	e := newEnv(t)
	owner := e.user(t, testIssuer, "owner")
	dave := e.user(t, testIssuer, "dave")
	group := e.group(t, owner, "Comite de direction")
	e.join(t, group, dave, "member")
	h := newHandler(t, e.app, provision.PolicyBoth, asAccount("dave"))
	if got := list(t, h); len(got) != 1 {
		t.Fatalf("member: %+v", got)
	}

	e.leave(t, group, dave)
	e.archive(t, group)
	rec := do(h, http.MethodGet, spaces.Pattern)
	if strings.Contains(rec.Body.String(), "direction") || strings.Contains(rec.Body.String(), group) {
		t.Errorf("a removed member was served the group: %s", rec.Body)
	}
}

func TestAccessDecideStillDecides(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, testIssuer, "alice")
	mallory := e.user(t, testIssuer, "mallory")
	alicePersonal := e.personal(t, alice, "")

	// Corrupt the data behind the triggers of the migration: mallory is a
	// member of alice's personal tenant. access.Decide reserves a personal
	// tenant to its owner, so only alice may see it.
	tx, err := e.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'owner')`, alicePersonal, mallory); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	if got := list(t, newHandler(t, e.app, provision.PolicyBoth, asAccount("mallory"))); len(got) != 0 {
		t.Errorf("mallory saw %+v", got)
	}
	if got := ids(list(t, newHandler(t, e.app, provision.PolicyBoth, asAccount("alice")))); !reflect.DeepEqual(got, []string{alicePersonal}) {
		t.Errorf("alice saw %v, want her personal tenant", got)
	}
}

func TestAccountIsThePairIssuerSubject(t *testing.T) {
	e := newEnv(t)
	const other = "https://other-idp.test/realms/canvas"
	a := e.user(t, testIssuer, "same-subject")
	b := e.user(t, other, "same-subject")
	ga := e.group(t, a, "Groupe A")
	gb := e.group(t, b, "Groupe B")

	viaA := list(t, newHandler(t, e.app, provision.PolicyBoth, stubAuth{id: httpapi.Identity{Issuer: testIssuer, Subject: "same-subject"}}))
	viaB := list(t, newHandler(t, e.app, provision.PolicyBoth, stubAuth{id: httpapi.Identity{Issuer: other, Subject: "same-subject"}}))
	if !reflect.DeepEqual(ids(viaA), []string{ga}) || !reflect.DeepEqual(ids(viaB), []string{gb}) {
		t.Errorf("issuer A saw %v, issuer B saw %v", ids(viaA), ids(viaB))
	}
	// Same pair with a different case or padding is another account, not a match.
	for _, subject := range []string{"SAME-SUBJECT", " same-subject", "same-subject "} {
		h := newHandler(t, e.app, provision.PolicyBoth, stubAuth{id: httpapi.Identity{Issuer: testIssuer, Subject: subject}})
		if got := list(t, h); len(got) != 0 {
			t.Errorf("subject %q matched an account: %+v", subject, got)
		}
	}
}

func TestIdentityComesOnlyFromTheAuthenticator(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, testIssuer, "alice")
	bob := e.user(t, testIssuer, "bob")
	e.group(t, alice, "Equipe d'Alice")
	bobGroup := e.group(t, bob, "Equipe de Bob")
	h := newHandler(t, e.app, provision.PolicyBoth, asAccount("bob"))

	rec := do(h, http.MethodGet, spaces.Pattern+"?user=alice&subject=alice&tenant_id="+alice+"&issuer="+testIssuer,
		"X-User", "alice", "X-Forwarded-User", "alice", "X-Subject", "alice", "X-Tenant-Id", alice,
		"Authorization", "Bearer alice", "Cookie", "sub=alice")
	got := decode(t, rec)
	if !reflect.DeepEqual(ids(got), []string{bobGroup}) || strings.Contains(rec.Body.String(), "Alice") {
		t.Errorf("browser input changed the answer: %s", rec.Body)
	}
}

func TestOrderIsDeterministic(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, testIssuer, "alice")
	// Inserted out of order on purpose. Personal first, then groups by name
	// ignoring case, then by raw name, then by id.
	zed := e.group(t, alice, "Zed")
	beta := e.group(t, alice, "beta")
	upper := e.group(t, alice, "Alpha")
	lower := e.group(t, alice, "alpha")
	personal := e.personal(t, alice, "")
	twins := []string{e.group(t, alice, "Jumeaux"), e.group(t, alice, "Jumeaux"), e.group(t, alice, "Jumeaux")}
	sort.Strings(twins)

	want := append([]string{personal, upper, lower, beta}, twins...)
	want = append(want, zed)
	h := newHandler(t, e.app, provision.PolicyBoth, asAccount("alice"))
	for i := 0; i < 5; i++ {
		if got := ids(list(t, h)); !reflect.DeepEqual(got, want) {
			t.Fatalf("call %d: got %v, want %v", i, got, want)
		}
	}
}

func TestHeadHasNoBody(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, testIssuer, "alice")
	e.group(t, alice, "Equipe")
	rec := do(newHandler(t, e.app, provision.PolicyBoth, asAccount("alice")), http.MethodHead, spaces.Pattern)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD = %d with %d body bytes, want 200 and none", rec.Code, rec.Body.Len())
	}
}

func TestOutagesAreUnavailableAndRevealNothing(t *testing.T) {
	t.Run("pool closed", func(t *testing.T) {
		e := newEnv(t)
		alice := e.user(t, testIssuer, "alice")
		e.group(t, alice, "Equipe")
		h := newHandler(t, e.app, provision.PolicyBoth, asAccount("alice"))
		list(t, h)
		e.app.Close()
		wantProblem(t, do(h, http.MethodGet, spaces.Pattern), http.StatusServiceUnavailable, "unavailable")
	})

	t.Run("database refuses the role", func(t *testing.T) {
		e := newEnv(t)
		alice := e.user(t, testIssuer, "alice")
		e.group(t, alice, "Equipe secrete")
		h := newHandler(t, e.app, provision.PolicyBoth, asAccount("alice"))
		list(t, h)
		e.exec(t, `REVOKE SELECT ON memberships FROM gw_app`)
		rec := do(h, http.MethodGet, spaces.Pattern)
		wantProblem(t, rec, http.StatusServiceUnavailable, "unavailable")
		for _, leak := range []string{"permission", "memberships", "SQLSTATE", "secrete"} {
			if strings.Contains(rec.Body.String(), leak) {
				t.Errorf("body leaks %q: %s", leak, rec.Body)
			}
		}
	})

	t.Run("server unreachable", func(t *testing.T) {
		h := newHandler(t, unreachableDB(t), provision.PolicyBoth, asAccount("alice"))
		wantProblem(t, do(h, http.MethodGet, spaces.Pattern), http.StatusServiceUnavailable, "unavailable")
	})

	t.Run("group without a name", func(t *testing.T) {
		// An unknown label is never replaced by a blank or a guess, and it does
		// not turn into a partial list that hides a space.
		e := newEnv(t)
		e.relaxNameRule(t) // 0002 forbids an unnamed group: corrupt the data
		alice := e.user(t, testIssuer, "alice")
		e.personal(t, alice, "")
		e.bareGroup(t, alice)
		wantProblem(t, do(newHandler(t, e.app, provision.PolicyBoth, asAccount("alice")), http.MethodGet, spaces.Pattern),
			http.StatusServiceUnavailable, "unavailable")
	})

	t.Run("canceled request", func(t *testing.T) {
		e := newEnv(t)
		alice := e.user(t, testIssuer, "alice")
		e.group(t, alice, "Equipe")
		h := newHandler(t, e.app, provision.PolicyBoth, asAccount("alice"))
		req := httptest.NewRequest(http.MethodGet, spaces.Pattern, nil)
		ctx, cancel := contextCanceled()
		defer cancel()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req.WithContext(ctx))
		wantProblem(t, rec, http.StatusServiceUnavailable, "unavailable")
	})
}

func contextCanceled() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx, cancel
}
