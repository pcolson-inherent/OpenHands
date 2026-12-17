package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/api"
	"github.com/pcolson-inherent/openhands/gateway/internal/groups"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

const (
	groupA       = "5f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	groupCreated = "6a3d2e5f-6b7c-4d8e-9f0a-1b2c3d4e5f60"
	groupUnknown = "7b4e3f60-7c8d-4e9f-a0b1-2c3d4e5f6071"
)

// spec is the subset of the OpenAPI document the contract test reads.
type spec struct {
	Info struct {
		Version string `json:"version"`
	} `json:"info"`
	Paths map[string]map[string]struct {
		Security  []map[string][]string  `json:"security"`
		Responses map[string]responseDoc `json:"responses"`
	} `json:"paths"`
	Components struct {
		Parameters struct {
			TenantID struct {
				Schema struct {
					Not struct{ Const string }
				}
			} `json:"TenantId"`
			GroupID struct {
				Schema struct {
					Not struct{ Const string }
				}
			} `json:"GroupId"`
		}
		Responses struct {
			Unauthenticated struct {
				Headers map[string]struct {
					Required bool
					Schema   struct{ Const string }
				}
			}
		}
		Schemas struct {
			Problem struct {
				Properties struct {
					Code struct {
						Enum []string `json:"enum"`
					} `json:"code"`
				} `json:"properties"`
			} `json:"Problem"`
		} `json:"schemas"`
	} `json:"components"`
}

type responseDoc struct {
	Ref     string `json:"$ref"`
	Headers map[string]struct {
		Required bool `json:"required"`
		Schema   struct {
			Const   string `json:"const"`
			Pattern string `json:"pattern"`
		} `json:"schema"`
	} `json:"headers"`
}

func loadSpec(t *testing.T) spec {
	t.Helper()
	var s spec
	if err := json.Unmarshal(api.OpenAPI, &s); err != nil {
		t.Fatalf("embedded OpenAPI document is not valid JSON: %v", err)
	}
	return s
}

func TestContractIsVersionedAndServedVerbatim(t *testing.T) {
	s := loadSpec(t)
	if !regexp.MustCompile(`^1\.\d+\.\d+$`).MatchString(s.Info.Version) {
		t.Fatalf("info.version = %q, want 1.x.y to match the /v1 prefix", s.Info.Version)
	}
	for path := range s.Paths {
		if strings.HasPrefix(path, "/v") && !strings.HasPrefix(path, "/v1/") {
			t.Errorf("%s is not under the /v1 prefix of contract version %s", path, s.Info.Version)
		}
	}

	res := do(t, newFixture().handler(t), http.MethodGet, "/v1/openapi.json", nil)
	if res.status != http.StatusOK || string(res.body) != string(api.OpenAPI) {
		t.Fatalf("served contract differs from the embedded one (status %d)", res.status)
	}
	if ct := res.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q", ct)
	}
}

func TestEveryNonPublicOperationDeclaresTheFailClosedErrors(t *testing.T) {
	s := loadSpec(t)
	for path, ops := range s.Paths {
		for method, op := range ops {
			if len(op.Security) == 0 {
				continue
			}
			for _, status := range []string{"401", "403", "503"} {
				// The discovery endpoint returns an empty list for accounts with no spaces.
				if path == "/v1/tenants" && status == "403" {
					continue
				}
				if _, ok := op.Responses[status]; !ok {
					t.Errorf("%s %s does not declare %s", strings.ToUpper(method), path, status)
				}
			}
		}
	}
}

// contractGroupStore drives the real groups service and HTTP handler through
// every documented group outcome without duplicating their domain rules.
type contractGroupStore struct {
	group   groups.Group
	member  groups.Identity
	role    groups.Role
	list    []groups.GroupMembership
	listErr error
	create  error
	getErr  error
	update  error
	archive error
}

func newContractGroupStore() *contractGroupStore {
	id, err := tenant.Parse(groupA)
	if err != nil {
		panic(err)
	}
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	return &contractGroupStore{
		group:  groups.Group{ID: id, Kind: groups.KindGroup, Name: "Platform", CreatedAt: now, UpdatedAt: now},
		member: groups.Identity{Issuer: alice.Issuer, Subject: alice.Subject},
		role:   groups.RoleOwner,
	}
}

func (s *contractGroupStore) CreateGroupWithOwner(_ context.Context, group groups.Group, owner groups.Identity, ownerRole groups.Role) (groups.Group, error) {
	if s.create != nil {
		return groups.Group{}, s.create
	}
	group.Kind = groups.KindGroup
	s.group = group
	s.member = owner
	s.role = ownerRole
	return s.group, nil
}

func (s *contractGroupStore) GetGroupForMember(_ context.Context, id tenant.ID, member groups.Identity) (groups.Group, groups.Role, error) {
	if s.getErr != nil {
		return groups.Group{}, "", s.getErr
	}
	if member != s.member || id != s.group.ID {
		return groups.Group{}, "", groups.ErrNotFound
	}
	return s.group, s.role, nil
}

func (s *contractGroupStore) UpdateGroupName(_ context.Context, id tenant.ID, _ groups.Identity, name string, updatedAt time.Time) (groups.Group, error) {
	if s.update != nil {
		return groups.Group{}, s.update
	}
	if id != s.group.ID {
		return groups.Group{}, groups.ErrNotFound
	}
	if s.group.Archived() {
		return groups.Group{}, groups.ErrArchived
	}
	s.group.Name = name
	s.group.UpdatedAt = updatedAt
	return s.group, nil
}

func (s *contractGroupStore) ArchiveGroup(_ context.Context, id tenant.ID, _ groups.Identity, archivedAt time.Time) (groups.Group, error) {
	if s.archive != nil {
		return groups.Group{}, s.archive
	}
	if id != s.group.ID {
		return groups.Group{}, groups.ErrNotFound
	}
	if !s.group.Archived() {
		at := archivedAt
		s.group.ArchivedAt = &at
		s.group.UpdatedAt = at
	}
	return s.group, nil
}

func (s *contractGroupStore) ListGroupsForMember(_ context.Context, member groups.Identity) ([]groups.GroupMembership, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	if len(s.list) > 0 {
		return s.list, nil
	}
	if member != s.member {
		return nil, nil
	}
	return []groups.GroupMembership{{Group: s.group, Role: s.role}}, nil
}

type contractGroupEnv struct {
	store   *contractGroupStore
	creator groups.CreationAuthorizer
	now     time.Time
}

func newContractGroupEnv() *contractGroupEnv {
	return &contractGroupEnv{
		store:   newContractGroupStore(),
		creator: groups.NewCreationAllowlist(groups.Identity{Issuer: alice.Issuer, Subject: alice.Subject}),
		now:     time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC),
	}
}

func (e *contractGroupEnv) handler(t *testing.T, f *fixture) http.Handler {
	t.Helper()
	svc, err := groups.NewService(e.store, e.creator, groups.Options{
		Now: func() time.Time { return e.now },
		NewID: func() (tenant.ID, error) {
			return tenant.Parse(groupCreated)
		},
	})
	if err != nil {
		t.Fatalf("groups.NewService: %v", err)
	}
	auth := groups.AuthenticatorFunc(func(r *http.Request) (groups.Identity, error) {
		id, err := f.authenticate(r)
		if err != nil {
			if errors.Is(err, httpapi.ErrUnauthenticated) {
				return groups.Identity{}, groups.ErrUnauthenticated
			}
			return groups.Identity{}, groups.ErrUnavailable
		}
		return groups.Identity{Issuer: id.Issuer, Subject: id.Subject}, nil
	})
	groupHandler, err := groups.NewHandler(groups.HandlerDeps{Service: svc, Authenticator: auth})
	if err != nil {
		t.Fatalf("groups.NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	groupHandler.Register(mux)
	mux.Handle("/", f.handler(t))
	return mux
}

func groupPath(id string) string { return "/v1/groups/" + id }

var asAliceJSON = map[string]string{"X-Test-Session": "alice", "Content-Type": "application/json"}
var jsonOnly = map[string]string{"Content-Type": "application/json"}

func doBody(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) response {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	res := rec.Result()
	out := response{status: res.StatusCode, header: res.Header, body: rec.Body.Bytes()}
	if strings.HasPrefix(res.Header.Get("Content-Type"), "application/problem+json") {
		if err := json.Unmarshal(out.body, &out.problem); err != nil {
			t.Fatalf("invalid problem body %q: %v", out.body, err)
		}
	}
	return out
}

// Each scenario drives the real handler for one documented response, so the
// document and the implementation cannot drift apart.
func TestImplementationHonoursEveryDocumentedResponseAndNothingElse(t *testing.T) {
	s := loadSpec(t)

	type scenario struct {
		path        string // documented path template
		method      string // defaults to GET
		target      string // concrete request target
		body        string
		mutate      func(*fixture)
		mutateGroup func(*contractGroupEnv)
		headers     map[string]string
	}
	agents := "/v1/tenants/{tenant_id}/agents"
	groupsCollection := "/v1/groups"
	groupsItem := "/v1/groups/{group_id}"
	scenarios := []scenario{
		{path: "/healthz", target: "/healthz"},
		{path: "/readyz", target: "/readyz"},
		{path: "/readyz", target: "/readyz", mutate: func(f *fixture) {
			f.checks = map[string]httpapi.Checker{"kagent": checkFunc(func() error { return httpapi.ErrUnavailable })}
		}},
		{path: "/v1/openapi.json", target: "/v1/openapi.json"},
		{path: agents, target: agentsPath(tenantA), headers: asAlice},
		{path: agents, target: agentsPath(tenantA)},
		{path: agents, target: agentsPath(tenantB), headers: asAlice},
		{path: agents, target: agentsPath(tenantA), headers: asAlice, mutate: func(f *fixture) {
			f.catalog = func(httpapi.Identity, tenant.ID) ([]httpapi.Agent, error) { return nil, httpapi.ErrUnavailable }
		}},
		{path: agents, target: agentsPath("not-a-uuid"), headers: asAlice},

		// GET /v1/groups
		{path: groupsCollection, target: groupsCollection, headers: asAlice},
		{path: groupsCollection, target: groupsCollection},
		{path: groupsCollection, target: groupsCollection, headers: asAlice, mutateGroup: func(e *contractGroupEnv) {
			e.store.listErr = groups.ErrForbidden
		}},
		{path: groupsCollection, target: groupsCollection, headers: asAlice, mutateGroup: func(e *contractGroupEnv) {
			e.store.listErr = errors.New("group store unavailable: secret-token-in-error")
		}},

		// POST /v1/groups
		{path: groupsCollection, method: http.MethodPost, target: groupsCollection, body: `{"name":"Platform"}`, headers: asAliceJSON},
		{path: groupsCollection, method: http.MethodPost, target: groupsCollection, body: `{`, headers: asAliceJSON},
		{path: groupsCollection, method: http.MethodPost, target: groupsCollection, body: `{"name":"   "}`, headers: asAliceJSON},
		{path: groupsCollection, method: http.MethodPost, target: groupsCollection, body: `{"name":"Platform"}`, headers: jsonOnly},
		{path: groupsCollection, method: http.MethodPost, target: groupsCollection, body: `{"name":"Platform"}`, headers: asAliceJSON, mutateGroup: func(e *contractGroupEnv) {
			e.creator = groups.DenyAllCreation{}
		}},
		{path: groupsCollection, method: http.MethodPost, target: groupsCollection, body: `{"name":"Platform"}`, headers: asAliceJSON, mutateGroup: func(e *contractGroupEnv) {
			e.store.create = errors.New("group store unavailable: secret-token-in-error")
		}},

		// PATCH /v1/groups/{group_id}
		{path: groupsItem, method: http.MethodPatch, target: groupPath(groupA), body: `{"name":"Renamed"}`, headers: asAliceJSON},
		{path: groupsItem, method: http.MethodPatch, target: groupPath("not-a-uuid"), body: `{"name":"Renamed"}`, headers: asAliceJSON},
		{path: groupsItem, method: http.MethodPatch, target: groupPath(groupA), body: `{`, headers: asAliceJSON},
		{path: groupsItem, method: http.MethodPatch, target: groupPath(groupA), body: `{"name":"   "}`, headers: asAliceJSON},
		{path: groupsItem, method: http.MethodPatch, target: groupPath(groupA), body: `{"name":"Renamed"}`, headers: jsonOnly},
		{path: groupsItem, method: http.MethodPatch, target: groupPath(groupA), body: `{"name":"Renamed"}`, headers: asAliceJSON, mutateGroup: func(e *contractGroupEnv) {
			e.store.role = groups.RoleReader
		}},
		{path: groupsItem, method: http.MethodPatch, target: groupPath(groupUnknown), body: `{"name":"Renamed"}`, headers: asAliceJSON},
		{path: groupsItem, method: http.MethodPatch, target: groupPath(groupA), body: `{"name":"Renamed"}`, headers: asAliceJSON, mutateGroup: func(e *contractGroupEnv) {
			at := e.now
			e.store.group.ArchivedAt = &at
		}},
		{path: groupsItem, method: http.MethodPatch, target: groupPath(groupA), body: `{"name":"Renamed"}`, headers: asAliceJSON, mutateGroup: func(e *contractGroupEnv) {
			e.store.update = errors.New("group store unavailable: secret-token-in-error")
		}},

		// DELETE /v1/groups/{group_id}
		{path: groupsItem, method: http.MethodDelete, target: groupPath(groupA), headers: asAlice},
		{path: groupsItem, method: http.MethodDelete, target: groupPath("not-a-uuid"), headers: asAlice},
		{path: groupsItem, method: http.MethodDelete, target: groupPath(groupA)},
		{path: groupsItem, method: http.MethodDelete, target: groupPath(groupA), headers: asAlice, mutateGroup: func(e *contractGroupEnv) {
			e.store.role = groups.RoleAdmin
		}},
		{path: groupsItem, method: http.MethodDelete, target: groupPath(groupUnknown), headers: asAlice},
		{path: groupsItem, method: http.MethodDelete, target: groupPath(groupA), headers: asAlice, mutateGroup: func(e *contractGroupEnv) {
			e.store.archive = errors.New("group store unavailable: secret-token-in-error")
		}},
	}

	documented := map[string]bool{}
	for path, ops := range s.Paths {
		// Audit, discovery and membership routes have managed HTTP tests in cmd/gateway.
		switch path {
		case "/v1/tenants/{tenant_id}/audit", "/v1/tenants", "/v1/tenants/{tenant_id}/members", "/v1/tenants/{tenant_id}/members/{user_id}", "/v1/tenants/{tenant_id}/leave", "/v1/tenants/{tenant_id}/ownership-transfer":
			continue
		}
		for method, op := range ops {
			for status := range op.Responses {
				documented[strings.ToUpper(method)+" "+path+" "+status] = true
			}
		}
	}

	enum := map[string]bool{}
	for _, c := range s.Components.Schemas.Problem.Properties.Code.Enum {
		enum[c] = true
	}

	produced := map[string]bool{}
	codes := map[string]bool{}
	for _, sc := range scenarios {
		method := sc.method
		if method == "" {
			method = http.MethodGet
		}
		f := newFixture()
		if sc.mutate != nil {
			sc.mutate(f)
		}
		env := newContractGroupEnv()
		if sc.mutateGroup != nil {
			sc.mutateGroup(env)
		}
		res := doBody(t, env.handler(t, f), method, sc.target, sc.body, sc.headers)

		key := method + " " + sc.path + " " + strconv.Itoa(res.status)
		produced[key] = true
		if !documented[key] {
			t.Errorf("implementation answered %s which the contract does not document", key)
		}
		if res.problem.Code != "" {
			codes[res.problem.Code] = true
			if !enum[res.problem.Code] {
				t.Errorf("%s emits problem code %q missing from the Problem.code enum", key, res.problem.Code)
			}
		}
		if strings.Contains(string(res.body), "secret-token-in-error") {
			t.Errorf("%s leaks upstream error text: %s", key, res.body)
		}
	}
	for key := range documented {
		if !produced[key] {
			t.Errorf("contract documents %s but no scenario exercises it", key)
		}
	}
	for _, want := range []string{
		"invalid_request", "invalid_name", "invalid_tenant",
		"unauthenticated", "forbidden", "not_found", "archived", "unavailable",
	} {
		if !codes[want] {
			t.Errorf("no documented scenario produced problem code %q", want)
		}
	}
}

func TestSessionChallengeMatchesContract(t *testing.T) {
	challenge := loadSpec(t).Components.Responses.Unauthenticated.Headers["WWW-Authenticate"]
	res := do(t, newFixture().handler(t), http.MethodGet, agentsPath(tenantA), nil)
	got := res.header.Get("WWW-Authenticate")
	if res.status != http.StatusUnauthorized || !challenge.Required || got == "" || got != challenge.Schema.Const {
		t.Fatalf("status %d, challenge %q, contract %+v", res.status, got, challenge)
	}
}

func TestGroupSessionChallengeMatchesContract(t *testing.T) {
	challenge := loadSpec(t).Components.Responses.Unauthenticated.Headers["WWW-Authenticate"]
	h := newContractGroupEnv().handler(t, newFixture())
	for _, tc := range []struct{ method, target, body string }{
		{http.MethodGet, "/v1/groups", ""},
		{http.MethodPost, "/v1/groups", `{"name":"Platform"}`},
		{http.MethodPatch, groupPath(groupA), `{"name":"Renamed"}`},
		{http.MethodDelete, groupPath(groupA), ""},
	} {
		res := doBody(t, h, tc.method, tc.target, tc.body, jsonOnly)
		got := res.header.Get("WWW-Authenticate")
		if res.status != http.StatusUnauthorized || !challenge.Required || got == "" || got != challenge.Schema.Const {
			t.Errorf("%s %s: status %d, challenge %q, contract %+v", tc.method, tc.target, res.status, got, challenge)
		}
	}
}

func TestNilTenantRejectedByContractAndRoute(t *testing.T) {
	const nilID = "00000000-0000-0000-0000-000000000000"
	if loadSpec(t).Components.Parameters.TenantID.Schema.Not.Const != nilID {
		t.Error("tenant parameter must exclude the nil UUID")
	}
	res := do(t, newFixture().handler(t), http.MethodGet, agentsPath(nilID), asAlice)
	if res.status != http.StatusBadRequest || res.problem.Code != "invalid_tenant" {
		t.Fatalf("nil tenant returned %d %q", res.status, res.problem.Code)
	}
}

func TestGroupContractRejectsNilIdentifierAndDocumentsLocation(t *testing.T) {
	const nilID = "00000000-0000-0000-0000-000000000000"
	s := loadSpec(t)
	if s.Components.Parameters.GroupID.Schema.Not.Const != nilID {
		t.Error("group parameter must exclude the nil UUID")
	}
	location := s.Paths["/v1/groups"]["post"].Responses["201"].Headers["Location"]
	if !location.Required || location.Schema.Pattern == "" || !regexp.MustCompile(location.Schema.Pattern).MatchString(groupPath(groupA)) {
		t.Fatalf("Location header contract = %+v, want a required pattern matching /v1/groups/{uuid}", location)
	}
	pattern := regexp.MustCompile(location.Schema.Pattern)
	if pattern.MatchString(groupPath("not-a-uuid")) {
		t.Fatal("Location header pattern accepts a non-UUID group id")
	}

	f := newFixture()
	env := newContractGroupEnv()
	res := doBody(t, env.handler(t, f), http.MethodPost, "/v1/groups", `{"name":"Platform"}`, asAliceJSON)
	if res.status != http.StatusCreated || !pattern.MatchString(res.header.Get("Location")) {
		t.Fatalf("created group returned %d Location %q, want 201 matching %s", res.status, res.header.Get("Location"), location.Schema.Pattern)
	}

	res = doBody(t, env.handler(t, newFixture()), http.MethodPatch, groupPath(nilID), `{"name":"Platform"}`, asAliceJSON)
	if res.status != http.StatusBadRequest || res.problem.Code != "invalid_tenant" {
		t.Fatalf("nil group returned %d %q", res.status, res.problem.Code)
	}
}
