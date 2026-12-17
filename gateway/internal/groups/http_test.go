package groups_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/groups"
)

type fakeAuthenticator struct {
	sessions map[string]groups.Identity
	err      error
	calls    int
}

func newFakeAuthenticator() *fakeAuthenticator {
	return &fakeAuthenticator{sessions: map[string]groups.Identity{
		"alice": alice,
		"bob":   bob,
		"carol": carol,
	}}
}

func (a *fakeAuthenticator) Authenticate(r *http.Request) (groups.Identity, error) {
	a.calls++
	if a.err != nil {
		return groups.Identity{}, a.err
	}
	id, ok := a.sessions[r.Header.Get("X-Test-Session")]
	if !ok {
		return groups.Identity{}, groups.ErrUnauthenticated
	}
	return id, nil
}

type httpFixture struct {
	store   *fakeStorage
	auth    *fakeAuthenticator
	svc     *groups.Service
	handler *groups.Handler
}

func buildHTTP(t *testing.T, store *fakeStorage, creator groups.CreationAuthorizer, auth *fakeAuthenticator, ids ...string) (*groups.Service, *groups.Handler) {
	t.Helper()
	svc := newService(t, store, creator, ids...)
	h, err := groups.NewHandler(groups.HandlerDeps{Service: svc, Authenticator: auth})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	return svc, h
}

func newHTTPFixture(t *testing.T) *httpFixture {
	t.Helper()
	store := newFakeStorage()
	auth := newFakeAuthenticator()
	svc, h := buildHTTP(t, store, allowedCreator(alice), auth, groupID, groupID2, groupID3)
	return &httpFixture{store: store, auth: auth, svc: svc, handler: h}
}

type httpResponse struct {
	status  int
	header  http.Header
	body    []byte
	problem groups.Problem
}

func doRequest(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) httpResponse {
	t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, target, nil)
	} else {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	res := rec.Result()
	defer res.Body.Close()
	out := httpResponse{status: res.StatusCode, header: res.Header, body: rec.Body.Bytes()}
	if strings.HasPrefix(res.Header.Get("Content-Type"), "application/problem+json") {
		if err := json.Unmarshal(out.body, &out.problem); err != nil {
			t.Fatalf("invalid problem body %q: %v", out.body, err)
		}
	}
	return out
}

func sessionHeader(session string) map[string]string {
	return map[string]string{"X-Test-Session": session}
}

type groupJSON struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Archived   bool       `json:"archived"`
	ArchivedAt *time.Time `json:"archived_at"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

type listItemJSON struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	Archived   bool       `json:"archived"`
	ArchivedAt *time.Time `json:"archived_at"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

type groupListJSON struct {
	Groups []listItemJSON `json:"groups"`
}

func decodeGroup(t *testing.T, res httpResponse) groupJSON {
	t.Helper()
	var g groupJSON
	if err := json.Unmarshal(res.body, &g); err != nil {
		t.Fatalf("decode group %s: %v", res.body, err)
	}
	return g
}

func decodeList(t *testing.T, res httpResponse) groupListJSON {
	t.Helper()
	var l groupListJSON
	if err := json.Unmarshal(res.body, &l); err != nil {
		t.Fatalf("decode list %s: %v", res.body, err)
	}
	return l
}

func assertProblem(t *testing.T, res httpResponse, status int, code string) {
	t.Helper()
	if res.status != status || res.problem.Code != code || res.problem.Status != status || res.problem.Title == "" {
		t.Fatalf("got status=%d problem=%+v body=%s, want %d %s", res.status, res.problem, res.body, status, code)
	}
	if ct := res.header.Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("Content-Type = %q, want application/problem+json", ct)
	}
	if res.problem.RequestID == "" || res.problem.RequestID != res.header.Get("X-Request-Id") {
		t.Fatalf("request id mismatch: header=%q body=%q", res.header.Get("X-Request-Id"), res.problem.RequestID)
	}
}

// ---------------------------------------------------------------------------
// Construction and full lifecycle
// ---------------------------------------------------------------------------

func TestNewHandlerRequiresServiceAndAuthenticator(t *testing.T) {
	store := newFakeStorage()
	svc := newService(t, store, allowedCreator(alice))
	auth := newFakeAuthenticator()

	if _, err := groups.NewHandler(groups.HandlerDeps{Authenticator: auth}); err == nil {
		t.Fatal("NewHandler accepted a nil service")
	}
	if _, err := groups.NewHandler(groups.HandlerDeps{Service: svc}); err == nil {
		t.Fatal("NewHandler accepted a nil authenticator")
	}
	if _, err := groups.NewHandler(groups.HandlerDeps{Service: svc, Authenticator: auth}); err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
}

func TestGroupLifecycleOverHTTP(t *testing.T) {
	f := newHTTPFixture(t)

	createdRes := doRequest(t, f.handler, http.MethodPost, "/v1/groups", `{"name":"  Platform  "}`, sessionHeader("alice"))
	if createdRes.status != http.StatusCreated {
		t.Fatalf("create status = %d body=%s", createdRes.status, createdRes.body)
	}
	if got := createdRes.header.Get("Location"); got != "/v1/groups/"+groupID {
		t.Fatalf("Location = %q", got)
	}
	if ct := createdRes.header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	created := decodeGroup(t, createdRes)
	if created.ID != groupID || created.Name != "Platform" || created.Archived || created.ArchivedAt != nil {
		t.Fatalf("created = %+v", created)
	}
	if !created.CreatedAt.Equal(now1) || !created.UpdatedAt.Equal(now1) {
		t.Fatalf("created timestamps = %+v", created)
	}
	if f.store.createCount() != 1 || f.store.lastOwnerRole != groups.RoleOwner || f.store.lastOwner != alice {
		t.Fatalf("atomic owner not created through HTTP path: calls=%d owner=%+v role=%q", f.store.createCount(), f.store.lastOwner, f.store.lastOwnerRole)
	}

	renamedRes := doRequest(t, f.handler, http.MethodPatch, "/v1/groups/"+groupID, `{"name":"Renamed"}`, sessionHeader("alice"))
	if renamedRes.status != http.StatusOK {
		t.Fatalf("rename status = %d body=%s", renamedRes.status, renamedRes.body)
	}
	renamed := decodeGroup(t, renamedRes)
	if renamed.ID != groupID || renamed.Name != "Renamed" {
		t.Fatalf("renamed = %+v", renamed)
	}
	if !renamed.CreatedAt.Equal(now1) {
		t.Fatalf("rename changed created_at: %v", renamed.CreatedAt)
	}

	listRes := doRequest(t, f.handler, http.MethodGet, "/v1/groups", "", sessionHeader("alice"))
	if listRes.status != http.StatusOK {
		t.Fatalf("list status = %d body=%s", listRes.status, listRes.body)
	}
	list := decodeList(t, listRes)
	if len(list.Groups) != 1 {
		t.Fatalf("list = %+v", list)
	}
	item := list.Groups[0]
	if item.ID != groupID || item.Name != "Renamed" || item.Role != string(groups.RoleOwner) || item.Archived {
		t.Fatalf("list item = %+v", item)
	}

	archivedRes := doRequest(t, f.handler, http.MethodDelete, "/v1/groups/"+groupID, "", sessionHeader("alice"))
	if archivedRes.status != http.StatusOK {
		t.Fatalf("archive status = %d body=%s", archivedRes.status, archivedRes.body)
	}
	archived := decodeGroup(t, archivedRes)
	if archived.ID != groupID || !archived.Archived || archived.ArchivedAt == nil {
		t.Fatalf("archived = %+v", archived)
	}
	if f.store.archiveCount() != 1 {
		t.Fatalf("archive writes = %d, want 1", f.store.archiveCount())
	}

	afterArchiveRes := doRequest(t, f.handler, http.MethodPatch, "/v1/groups/"+groupID, `{"name":"Should fail"}`, sessionHeader("alice"))
	assertProblem(t, afterArchiveRes, http.StatusConflict, "archived")
	stored, _ := f.store.snapshot(groupID)
	if stored.Name != "Renamed" {
		t.Fatalf("archived group renamed to %q", stored.Name)
	}

	idempotentRes := doRequest(t, f.handler, http.MethodDelete, "/v1/groups/"+groupID, "", sessionHeader("alice"))
	if idempotentRes.status != http.StatusOK {
		t.Fatalf("repeat archive status = %d body=%s", idempotentRes.status, idempotentRes.body)
	}
	if f.store.archiveCount() != 1 {
		t.Fatalf("repeat archive wrote again: %d", f.store.archiveCount())
	}

	bobList := doRequest(t, f.handler, http.MethodGet, "/v1/groups", "", sessionHeader("bob"))
	if bobList.status != http.StatusOK {
		t.Fatalf("bob list status = %d body=%s", bobList.status, bobList.body)
	}
	if got := decodeList(t, bobList); len(got.Groups) != 0 {
		t.Fatalf("bob saw other users' groups: %+v", got.Groups)
	}
	if !strings.Contains(string(bobList.body), `"groups":[]`) {
		t.Fatalf("empty list is not encoded as []: %s", bobList.body)
	}
}

func TestHTTPAdminMayRenameButOnlyOwnerMayArchive(t *testing.T) {
	store := newFakeStorage()
	store.seed(groups.Group{
		ID: mustID(t, groupID), Kind: groups.KindGroup, Name: "Platform",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{
		alice: groups.RoleOwner,
		carol: groups.RoleAdmin,
	})
	auth := newFakeAuthenticator()
	_, h := buildHTTP(t, store, allowedCreator(alice), auth)

	renamed := doRequest(t, h, http.MethodPatch, "/v1/groups/"+groupID, `{"name":"Admin rename"}`, sessionHeader("carol"))
	if renamed.status != http.StatusOK {
		t.Fatalf("admin rename status = %d body=%s", renamed.status, renamed.body)
	}
	if got := decodeGroup(t, renamed); got.ID != groupID || got.Name != "Admin rename" {
		t.Fatalf("admin rename = %+v", got)
	}

	denied := doRequest(t, h, http.MethodDelete, "/v1/groups/"+groupID, "", sessionHeader("carol"))
	assertProblem(t, denied, http.StatusForbidden, "forbidden")
	stored, _ := store.snapshot(groupID)
	if stored.ArchivedAt != nil || stored.Name != "Admin rename" {
		t.Fatalf("admin archive mutated group: %+v", stored)
	}

	archived := doRequest(t, h, http.MethodDelete, "/v1/groups/"+groupID, "", sessionHeader("alice"))
	if archived.status != http.StatusOK {
		t.Fatalf("owner archive status = %d body=%s", archived.status, archived.body)
	}
}

func TestHTTPCreationRequiresExplicitAuthorization(t *testing.T) {
	f := newHTTPFixture(t)

	denied := doRequest(t, f.handler, http.MethodPost, "/v1/groups", `{"name":"Platform"}`, sessionHeader("bob"))
	assertProblem(t, denied, http.StatusForbidden, "forbidden")
	if f.store.createCount() != 0 {
		t.Fatalf("storage create called for unauthorized bob")
	}
	if _, ok := f.store.snapshot(groupID); ok {
		t.Fatal("unauthorized creation left a group behind")
	}

	allowed := doRequest(t, f.handler, http.MethodPost, "/v1/groups", `{"name":"Platform"}`, sessionHeader("alice"))
	if allowed.status != http.StatusCreated {
		t.Fatalf("alice create status = %d body=%s", allowed.status, allowed.body)
	}
}

func TestHTTPCrossTenantAndPersonalTenantAccessAreRefused(t *testing.T) {
	store := newFakeStorage()
	store.seed(groups.Group{
		ID: mustID(t, groupID), Kind: groups.KindGroup, Name: "Alice group",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{alice: groups.RoleOwner})
	store.seed(groups.Group{
		ID: mustID(t, groupID2), Kind: groups.KindGroup, Name: "Bob group",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{bob: groups.RoleOwner, alice: groups.RoleReader})
	store.seed(groups.Group{
		ID: mustID(t, personalID), Kind: groups.KindPersonal, Name: "Alice personal",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{alice: groups.RoleOwner})
	auth := newFakeAuthenticator()
	_, h := buildHTTP(t, store, allowedCreator(alice), auth)

	// Bob cannot touch Alice's group, and Alice's group is unchanged.
	bobRename := doRequest(t, h, http.MethodPatch, "/v1/groups/"+groupID, `{"name":"Hacked"}`, sessionHeader("bob"))
	assertProblem(t, bobRename, http.StatusNotFound, "not_found")
	bobArchive := doRequest(t, h, http.MethodDelete, "/v1/groups/"+groupID, "", sessionHeader("bob"))
	assertProblem(t, bobArchive, http.StatusNotFound, "not_found")
	stored, _ := store.snapshot(groupID)
	if stored.Name != "Alice group" || stored.ArchivedAt != nil {
		t.Fatalf("cross-tenant access mutated group: %+v", stored)
	}

	// Alice is only a reader in Bob's group: mutation is forbidden.
	readerRename := doRequest(t, h, http.MethodPatch, "/v1/groups/"+groupID2, `{"name":"Hacked"}`, sessionHeader("alice"))
	assertProblem(t, readerRename, http.StatusForbidden, "forbidden")
	readerArchive := doRequest(t, h, http.MethodDelete, "/v1/groups/"+groupID2, "", sessionHeader("alice"))
	assertProblem(t, readerArchive, http.StatusForbidden, "forbidden")
	storedBob, _ := store.snapshot(groupID2)
	if storedBob.Name != "Bob group" || storedBob.ArchivedAt != nil {
		t.Fatalf("reader mutated group: %+v", storedBob)
	}

	// The personal tenant can never be modified or listed by group routes.
	personalRename := doRequest(t, h, http.MethodPatch, "/v1/groups/"+personalID, `{"name":"Hacked"}`, sessionHeader("alice"))
	assertProblem(t, personalRename, http.StatusNotFound, "not_found")
	personalArchive := doRequest(t, h, http.MethodDelete, "/v1/groups/"+personalID, "", sessionHeader("alice"))
	assertProblem(t, personalArchive, http.StatusNotFound, "not_found")
	personal, _ := store.snapshot(personalID)
	if personal.Name != "Alice personal" || personal.ArchivedAt != nil {
		t.Fatalf("personal tenant mutated: %+v", personal)
	}

	aliceList := doRequest(t, h, http.MethodGet, "/v1/groups", "", sessionHeader("alice"))
	if aliceList.status != http.StatusOK {
		t.Fatalf("alice list status = %d body=%s", aliceList.status, aliceList.body)
	}
	aLists := decodeList(t, aliceList)
	if len(aLists.Groups) != 2 {
		t.Fatalf("alice groups = %+v", aLists.Groups)
	}
	for _, item := range aLists.Groups {
		if item.ID == personalID {
			t.Fatal("personal tenant listed as a group")
		}
		if item.ID == groupID && item.Role != string(groups.RoleOwner) {
			t.Fatalf("alice role = %q", item.Role)
		}
		if item.ID == groupID2 && item.Role != string(groups.RoleReader) {
			t.Fatalf("alice reader role = %q", item.Role)
		}
	}

	bobList := doRequest(t, h, http.MethodGet, "/v1/groups", "", sessionHeader("bob"))
	bLists := decodeList(t, bobList)
	if len(bLists.Groups) != 1 || bLists.Groups[0].ID != groupID2 {
		t.Fatalf("bob groups = %+v", bLists.Groups)
	}
}

// ---------------------------------------------------------------------------
// Authentication, spoofing and trust boundary
// ---------------------------------------------------------------------------

func TestHTTPAuthenticationFailuresAndSpoofedHeadersAreUntrusted(t *testing.T) {
	f := newHTTPFixture(t)
	spoofed := map[string]string{
		"X-User":              "alice",
		"X-Forwarded-User":    "alice",
		"X-Forwarded-Email":   "alice@example.invalid",
		"X-Auth-Request-User": "alice",
		"X-Remote-User":       "alice",
		"X-Tenant-Id":         groupID,
		"X-Group-Id":          groupID,
		"X-Kagent-Url":        "http://attacker.invalid",
		"Authorization":       "Bearer forged-token",
		"Cookie":              "sid=cookie-secret",
	}
	cases := []struct {
		method string
		target string
		body   string
	}{
		{http.MethodPost, "/v1/groups", `{"name":"Spoofed"}`},
		{http.MethodGet, "/v1/groups", ""},
		{http.MethodPatch, "/v1/groups/" + groupID, `{"name":"Spoofed"}`},
		{http.MethodDelete, "/v1/groups/" + groupID, ""},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.target, func(t *testing.T) {
			res := doRequest(t, f.handler, tc.method, tc.target, tc.body, spoofed)
			assertProblem(t, res, http.StatusUnauthorized, "unauthenticated")
			if strings.Contains(string(res.body), "forged-token") || strings.Contains(string(res.body), "cookie-secret") {
				t.Fatalf("problem leaks credentials: %s", res.body)
			}
		})
	}
	if f.store.createCount() != 0 || f.store.getCalls != 0 || f.store.updateCount() != 0 || f.store.archiveCount() != 0 || f.store.listCalls != 0 {
		t.Fatalf("storage reached without verification: create=%d get=%d update=%d archive=%d list=%d",
			f.store.createCount(), f.store.getCalls, f.store.updateCount(), f.store.archiveCount(), f.store.listCalls)
	}

	t.Run("authenticator outage is unavailable without leaking details", func(t *testing.T) {
		f := newHTTPFixture(t)
		f.auth.err = errors.New("oidc discovery failed: secret-token")
		res := doRequest(t, f.handler, http.MethodGet, "/v1/groups", "", sessionHeader("alice"))
		assertProblem(t, res, http.StatusServiceUnavailable, "unavailable")
		if strings.Contains(string(res.body), "secret-token") {
			t.Fatalf("problem leaks authenticator error: %s", res.body)
		}
		if f.store.listCalls != 0 {
			t.Fatal("storage reached when authentication was unavailable")
		}
	})

	t.Run("invalid verified identity is unauthenticated", func(t *testing.T) {
		f := newHTTPFixture(t)
		f.auth.sessions["broken"] = groups.Identity{Issuer: "https://idp.example", Subject: "   "}
		res := doRequest(t, f.handler, http.MethodGet, "/v1/groups", "", sessionHeader("broken"))
		assertProblem(t, res, http.StatusUnauthorized, "unauthenticated")
		if f.store.listCalls != 0 {
			t.Fatal("storage reached with an invalid identity")
		}
	})
}

func TestHTTPUnauthorizedResponsesCarryTheSessionChallenge(t *testing.T) {
	const challenge = `Session realm="canvas"`
	routes := []struct {
		method string
		target string
		body   string
	}{
		{http.MethodGet, "/v1/groups", ""},
		{http.MethodPost, "/v1/groups", `{"name":"Platform"}`},
		{http.MethodPatch, "/v1/groups/" + groupID, `{"name":"Renamed"}`},
		{http.MethodDelete, "/v1/groups/" + groupID, ""},
	}
	t.Run("missing session", func(t *testing.T) {
		f := newHTTPFixture(t)
		for _, tc := range routes {
			res := doRequest(t, f.handler, tc.method, tc.target, tc.body, nil)
			assertProblem(t, res, http.StatusUnauthorized, "unauthenticated")
			if got := res.header.Get("WWW-Authenticate"); got != challenge {
				t.Errorf("%s %s WWW-Authenticate = %q, want %q", tc.method, tc.target, got, challenge)
			}
		}
	})
	t.Run("invalid verified identity", func(t *testing.T) {
		f := newHTTPFixture(t)
		f.auth.sessions["broken"] = groups.Identity{Issuer: "https://idp.example", Subject: "   "}
		res := doRequest(t, f.handler, http.MethodGet, "/v1/groups", "", sessionHeader("broken"))
		assertProblem(t, res, http.StatusUnauthorized, "unauthenticated")
		if got := res.header.Get("WWW-Authenticate"); got != challenge {
			t.Errorf("WWW-Authenticate = %q, want %q", got, challenge)
		}
	})
	t.Run("only a 401 is challenged", func(t *testing.T) {
		f := newHTTPFixture(t)
		ok := doRequest(t, f.handler, http.MethodGet, "/v1/groups", "", sessionHeader("alice"))
		if ok.status != http.StatusOK || ok.header.Get("WWW-Authenticate") != "" {
			t.Fatalf("authenticated list = %d with challenge %q", ok.status, ok.header.Get("WWW-Authenticate"))
		}
		f.auth.err = errors.New("session store down")
		down := doRequest(t, f.handler, http.MethodGet, "/v1/groups", "", sessionHeader("alice"))
		assertProblem(t, down, http.StatusServiceUnavailable, "unavailable")
		if got := down.header.Get("WWW-Authenticate"); got != "" {
			t.Errorf("503 carries WWW-Authenticate %q", got)
		}
	})
}

func TestHTTPAuthenticatedRequestsUseVerifiedIdentityAndPathOnly(t *testing.T) {
	store := newFakeStorage()
	store.seed(groups.Group{
		ID: mustID(t, groupID), Kind: groups.KindGroup, Name: "Alice group",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{alice: groups.RoleOwner})
	store.seed(groups.Group{
		ID: mustID(t, groupID2), Kind: groups.KindGroup, Name: "Bob group",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{bob: groups.RoleOwner})
	auth := newFakeAuthenticator()
	_, h := buildHTTP(t, store, allowedCreator(alice), auth)

	headers := map[string]string{
		"X-Test-Session":   "alice",
		"X-User":           "bob",
		"X-Forwarded-User": "bob",
		"X-Tenant-Id":      groupID2,
		"X-Group-Id":       groupID2,
		"X-Request-Id":     "attacker-chosen",
	}
	res := doRequest(t, h, http.MethodGet, "/v1/groups?subject=bob&tenant_id="+groupID2+"&group_id="+groupID2, "", headers)
	if res.status != http.StatusOK {
		t.Fatalf("status = %d body=%s", res.status, res.body)
	}
	got := decodeList(t, res)
	if len(got.Groups) != 1 || got.Groups[0].ID != groupID {
		t.Fatalf("list = %+v, want only Alice's group", got.Groups)
	}
	if store.lastListMember != alice {
		t.Fatalf("storage queried for %+v, want verified alice", store.lastListMember)
	}
	if res.problem.RequestID != "" || res.header.Get("X-Request-Id") == "attacker-chosen" || res.header.Get("X-Request-Id") == "" {
		t.Fatalf("inbound request id trusted or response missing one: %q", res.header.Get("X-Request-Id"))
	}
	if res.header.Get("Cache-Control") != "no-store" || res.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("security headers missing: Cache-Control=%q nosniff=%q", res.header.Get("Cache-Control"), res.header.Get("X-Content-Type-Options"))
	}

	// The path selects the group; a query string cannot redirect the mutation.
	patch := doRequest(t, h, http.MethodPatch, "/v1/groups/"+groupID+"?group_id="+groupID2, `{"name":"Alice renamed"}`, headers)
	if patch.status != http.StatusOK {
		t.Fatalf("patch status = %d body=%s", patch.status, patch.body)
	}
	aliceGroup, _ := store.snapshot(groupID)
	bobGroup, _ := store.snapshot(groupID2)
	if aliceGroup.Name != "Alice renamed" || bobGroup.Name != "Bob group" {
		t.Fatalf("rename misrouted: alice=%q bob=%q", aliceGroup.Name, bobGroup.Name)
	}
}

// ---------------------------------------------------------------------------
// Input validation, methods, availability and registration
// ---------------------------------------------------------------------------

func TestHTTPValidationAndMethodNegotiation(t *testing.T) {
	f := newHTTPFixture(t)
	aliceHeaders := sessionHeader("alice")

	t.Run("malformed or oversized bodies are invalid_request", func(t *testing.T) {
		cases := map[string]struct {
			body    string
			headers map[string]string
		}{
			"broken json":        {`{"name":`, nil},
			"unknown field":      {`{"name":"A","owner":"bob"}`, nil},
			"client supplied id": {`{"id":"` + groupID + `","name":"A"}`, nil},
			"trailing json":      {`{"name":"A"}{"name":"B"}`, nil},
			"wrong type":         {`{"name":123}`, nil},
			"oversized body":     {`{"name":"` + strings.Repeat("a", 5000) + `"}`, nil},
			"wrong content type": {`{"name":"A"}`, map[string]string{"Content-Type": "text/plain"}},
		}
		for name, tc := range cases {
			t.Run(name, func(t *testing.T) {
				headers := sessionHeader("alice")
				for k, v := range tc.headers {
					headers[k] = v
				}
				res := doRequest(t, f.handler, http.MethodPost, "/v1/groups", tc.body, headers)
				assertProblem(t, res, http.StatusBadRequest, "invalid_request")
			})
		}
		if f.store.createCount() != 0 {
			t.Fatalf("invalid request reached storage: %d", f.store.createCount())
		}
	})

	t.Run("invalid UTF-8 is rejected before JSON replacement", func(t *testing.T) {
		body := `{"name":"a` + "\xff" + `b"}`
		for method, path := range map[string]string{"POST": "/v1/groups", "PATCH": "/v1/groups/" + groupID} {
			t.Run(method, func(t *testing.T) {
				assertProblem(t, doRequest(t, f.handler, method, path, body, aliceHeaders), http.StatusBadRequest, "invalid_request")
			})
		}
	})
	t.Run("invalid names", func(t *testing.T) {
		for _, body := range []string{`{"name":""}`, `{"name":"   "}`, `{"name":` + `"` + strings.Repeat("a", 101) + `"` + `}`} {
			res := doRequest(t, f.handler, http.MethodPost, "/v1/groups", body, aliceHeaders)
			assertProblem(t, res, http.StatusBadRequest, "invalid_name")
		}
		if f.store.createCount() != 0 {
			t.Fatal("invalid name reached storage")
		}
	})

	t.Run("invalid group identifiers", func(t *testing.T) {
		for _, id := range []string{"not-a-uuid", strings.ToUpper(groupID), "00000000-0000-0000-0000-000000000000", "personal"} {
			patch := doRequest(t, f.handler, http.MethodPatch, "/v1/groups/"+id, `{"name":"A"}`, aliceHeaders)
			assertProblem(t, patch, http.StatusBadRequest, "invalid_tenant")
			del := doRequest(t, f.handler, http.MethodDelete, "/v1/groups/"+id, "", aliceHeaders)
			assertProblem(t, del, http.StatusBadRequest, "invalid_tenant")
		}
	})

	t.Run("wrong methods and unknown paths", func(t *testing.T) {
		patchCollection := doRequest(t, f.handler, http.MethodPatch, "/v1/groups", `{"name":"A"}`, aliceHeaders)
		assertProblem(t, patchCollection, http.StatusMethodNotAllowed, "method_not_allowed")
		if got := patchCollection.header.Get("Allow"); got != "GET, HEAD, POST" {
			t.Fatalf("Allow = %q", got)
		}

		for _, method := range []string{http.MethodGet, http.MethodPost} {
			res := doRequest(t, f.handler, method, "/v1/groups/"+groupID, `{"name":"A"}`, aliceHeaders)
			assertProblem(t, res, http.StatusMethodNotAllowed, "method_not_allowed")
			if got := res.header.Get("Allow"); got != "DELETE, PATCH" {
				t.Fatalf("%s item Allow = %q", method, got)
			}
		}

		unknown := doRequest(t, f.handler, http.MethodGet, "/v1/groups/"+groupID+"/members", "", aliceHeaders)
		assertProblem(t, unknown, http.StatusNotFound, "not_found")
	})

	t.Run("storage outage is unavailable and never leaks details", func(t *testing.T) {
		f := newHTTPFixture(t)
		f.store.listErr = errors.New("dial tcp 10.0.0.7:5432 secret-token")
		res := doRequest(t, f.handler, http.MethodGet, "/v1/groups", "", aliceHeaders)
		assertProblem(t, res, http.StatusServiceUnavailable, "unavailable")
		if strings.Contains(string(res.body), "secret-token") || strings.Contains(string(res.body), "10.0.0.7") {
			t.Fatalf("problem leaks storage details: %s", res.body)
		}
	})
}

func TestHTTPRegisterMountsRoutesOnParentMux(t *testing.T) {
	f := newHTTPFixture(t)
	mux := http.NewServeMux()
	f.handler.Register(mux)

	res := doRequest(t, mux, http.MethodGet, "/v1/groups", "", sessionHeader("alice"))
	if res.status != http.StatusOK {
		t.Fatalf("registered route status = %d body=%s", res.status, res.body)
	}
}
