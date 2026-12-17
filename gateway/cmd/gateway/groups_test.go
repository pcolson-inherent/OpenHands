package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/session"
)

type groupTestResponse struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Archived   bool    `json:"archived"`
	ArchivedAt *string `json:"archived_at"`
	CreatedAt  string  `json:"created_at"`
	UpdatedAt  string  `json:"updated_at"`
}

type groupTestListItem struct {
	groupTestResponse
	Role string `json:"role"`
}

type groupTestList struct {
	Groups []groupTestListItem `json:"groups"`
}

type groupTestProblem struct {
	Code      string `json:"code"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	RequestID string `json:"request_id"`
}

// groupsGatewayOptions configures the real gateway process started by
// startGroupsGateway. Group routes are mounted by wireManaged, so the tests run
// the production composition and its environment parameters.
type groupsGatewayOptions struct {
	policy          string
	allowedCreators []string
	// prepare seeds the database before the gateway starts.
	prepare   func(db testDatabase, provider *fakeProvider)
	configure func(env map[string]string, provider *fakeProvider)
}

// startGroupsGateway starts the gateway through runWith, behind the TLS front
// of startGateway, with the account policy and group creators given as
// GATEWAY_ACCOUNT_POLICY and GATEWAY_GROUP_CREATORS. Without creators the
// default stays closed: nobody may create a group.
func startGroupsGateway(t *testing.T, opts groupsGatewayOptions) (*testGateway, testDatabase, *fakeProvider) {
	t.Helper()
	db, provider := newDatabase(t, true), newFakeProvider(t)
	if opts.prepare != nil {
		opts.prepare(db, provider)
	}
	if opts.policy == "" {
		opts.policy = "both"
	}
	g := startGateway(t, gatewayOptions{provider: provider, db: db, configure: func(env map[string]string) {
		env["GATEWAY_ACCOUNT_POLICY"] = opts.policy
		if len(opts.allowedCreators) > 0 {
			pairs := make([][2]string, 0, len(opts.allowedCreators))
			for _, subject := range opts.allowedCreators {
				pairs = append(pairs, [2]string{provider.issuer(), subject})
			}
			raw, err := json.Marshal(pairs)
			if err != nil {
				t.Fatal(err)
			}
			env["GATEWAY_GROUP_CREATORS"] = string(raw)
		}
		if opts.configure != nil {
			opts.configure(env, provider)
		}
	}})
	return g, db, provider
}

func (g *testGateway) doGroupJSON(c *http.Client, method, path, body string, headers map[string]string) (*http.Response, []byte) {
	g.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, g.origin+path, reader)
	if err != nil {
		g.t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		g.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		g.t.Fatal(err)
	}
	return resp, b
}

func groupMutationHeaders(origin, csrf string) map[string]string {
	h := map[string]string{
		"Content-Type": "application/json",
		"Origin":       origin,
	}
	if csrf != "" {
		h[session.CSRFHeader] = csrf
	}
	return h
}

func groupNameRequestBody(t *testing.T, name string) string {
	t.Helper()
	b, err := json.Marshal(struct {
		Name string `json:"name"`
	}{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func decodeGroupProblem(t *testing.T, body []byte) groupTestProblem {
	t.Helper()
	var p groupTestProblem
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("invalid problem body %q: %v", body, err)
	}
	return p
}

func requireGroupProblem(t *testing.T, resp *http.Response, body []byte, status int, code string) groupTestProblem {
	t.Helper()
	p := decodeGroupProblem(t, body)
	if resp.StatusCode != status || p.Code != code || p.Status != status || p.RequestID == "" {
		t.Fatalf("response = %d %+v (body %s), want %d %s with request_id", resp.StatusCode, p, body, status, code)
	}
	if resp.Header.Get("X-Request-Id") != p.RequestID {
		t.Errorf("X-Request-Id = %q, problem request_id = %q", resp.Header.Get("X-Request-Id"), p.RequestID)
	}
	return p
}

func requireSessionProblem(t *testing.T, resp *http.Response, body []byte, status int, code string) {
	t.Helper()
	var p struct {
		Code   string `json:"code"`
		Status int    `json:"status"`
	}
	if err := json.Unmarshal(body, &p); err != nil || resp.StatusCode != status || p.Code != code || p.Status != status {
		t.Fatalf("response = %d %q (body %s), want %d %s", resp.StatusCode, p.Code, body, status, code)
	}
}

func createGroupThroughAPI(t *testing.T, g *testGateway, c *http.Client, csrf, name string) groupTestResponse {
	t.Helper()
	h := groupMutationHeaders(g.origin, csrf)
	resp, body := g.doGroupJSON(c, http.MethodPost, "/v1/groups", groupNameRequestBody(t, name), h)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/groups = %d %s, want 201", resp.StatusCode, body)
	}
	var got groupTestResponse
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("create group response: %v (body %s)", err, body)
	}
	location := resp.Header.Get("Location")
	if got.ID == "" || location != "/v1/groups/"+got.ID {
		t.Fatalf("created group id %q Location %q, want matching /v1/groups/{id}", got.ID, location)
	}
	if got.Name != name || got.Archived || got.ArchivedAt != nil {
		t.Fatalf("created group = %+v, want active group named %q", got, name)
	}
	return got
}

func listGroupsThroughAPI(t *testing.T, g *testGateway, c *http.Client) groupTestList {
	t.Helper()
	resp, body := g.doGroupJSON(c, http.MethodGet, "/v1/groups", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/groups = %d %s, want 200", resp.StatusCode, body)
	}
	var got groupTestList
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("list groups response: %v (body %s)", err, body)
	}
	return got
}

func loginGroupSubject(t *testing.T, g *testGateway, provider *fakeProvider, subject string) (*http.Client, string) {
	t.Helper()
	provider.loginAs(subject)
	c := g.browser()
	if end := g.login(c); end.Request.URL.Path != "/app" {
		t.Fatalf("login of %s ended at %s (status %d)", subject, end.Request.URL, end.StatusCode)
	}
	return c, g.csrf(c)
}

func groupUserID(t *testing.T, db testDatabase, issuer, subject string) string {
	t.Helper()
	var id string
	if err := db.DB.QueryRow(`SELECT user_id::text FROM external_references WHERE issuer = $1 AND subject = $2`, issuer, subject).Scan(&id); err != nil {
		t.Fatalf("resolve user %q: %v", subject, err)
	}
	return id
}

func addGroupMembership(t *testing.T, db testDatabase, groupID, userID, role string) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, $3)`, groupID, userID, role); err != nil {
		t.Fatalf("insert membership %s for %s: %v", role, userID, err)
	}
}

func TestManagedGroupPolicyMatrix(t *testing.T) {
	cases := []struct {
		policy         string
		groupsExposed  bool
		personalTenant bool
	}{
		{policy: "personal", groupsExposed: false, personalTenant: true},
		{policy: "groups", groupsExposed: true, personalTenant: false},
		{policy: "both", groupsExposed: true, personalTenant: true},
	}
	for _, tc := range cases {
		t.Run(tc.policy, func(t *testing.T) {
			g, db, provider := startGroupsGateway(t, groupsGatewayOptions{policy: tc.policy, allowedCreators: []string{"user-1"}})

			// Anonymous access follows the policy without exposing group data.
			anonResp, anonBody := g.doGroupJSON(g.browser(), http.MethodGet, "/v1/groups", "", nil)
			if tc.groupsExposed {
				requireGroupProblem(t, anonResp, anonBody, http.StatusUnauthorized, "unauthenticated")
				if got := anonResp.Header.Get("WWW-Authenticate"); got != `Session realm="canvas"` {
					t.Fatalf("WWW-Authenticate = %q, want Session challenge", got)
				}
			} else {
				requireGroupProblem(t, anonResp, anonBody, http.StatusNotFound, "not_found")
			}

			owner, token := loginGroupSubject(t, g, provider, "user-1")
			personalCount := db.count(t, `SELECT count(*) FROM tenants WHERE kind = 'personal'`)
			if tc.personalTenant != (personalCount > 0) {
				t.Fatalf("personal tenants = %d, want policy %s to create one=%v", personalCount, tc.policy, tc.personalTenant)
			}

			// Spoofed identity headers cannot change the session-derived identity.
			spoofed := map[string]string{
				"X-User":           "user-2",
				"X-Forwarded-User": "user-2",
				"X-Tenant-Id":      "00000000-0000-0000-0000-000000000001",
				"X-Request-Id":     "attacker-chosen",
			}
			resp, body := g.doGroupJSON(owner, http.MethodGet, "/v1/groups", "", spoofed)
			if tc.groupsExposed {
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("GET /v1/groups = %d %s, want 200", resp.StatusCode, body)
				}
				var list groupTestList
				if err := json.Unmarshal(body, &list); err != nil || len(list.Groups) != 0 {
					t.Fatalf("initial groups = %s, want empty list", body)
				}
			} else {
				requireGroupProblem(t, resp, body, http.StatusNotFound, "not_found")
			}

			resp, body = g.doGroupJSON(owner, http.MethodPost, "/v1/groups", groupNameRequestBody(t, "Platform"), groupMutationHeaders(g.origin, token))
			if !tc.groupsExposed {
				requireGroupProblem(t, resp, body, http.StatusNotFound, "not_found")
				if n := db.count(t, `SELECT count(*) FROM tenants WHERE kind = 'group'`); n != 0 {
					t.Fatalf("personal policy created %d group tenants", n)
				}
				return
			}
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("POST /v1/groups = %d %s, want 201", resp.StatusCode, body)
			}
			var created groupTestResponse
			if err := json.Unmarshal(body, &created); err != nil || created.ID == "" {
				t.Fatalf("create group = %d %s", resp.StatusCode, body)
			}
			location := resp.Header.Get("Location")
			if location != "/v1/groups/"+created.ID {
				t.Fatalf("Location = %q, want /v1/groups/%s", location, created.ID)
			}
			if n := db.count(t, `SELECT count(*) FROM tenants WHERE kind = 'group'`); n != 1 {
				t.Fatalf("group tenants = %d, want 1", n)
			}
			ownerID := groupUserID(t, db, provider.issuer(), "user-1")
			if n := db.count(t, `SELECT count(*) FROM memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid AND role = 'owner'`, created.ID, ownerID); n != 1 {
				t.Fatalf("owner membership missing for created group: %d", n)
			}

			// The list contains the group, never the personal tenant.
			list := listGroupsThroughAPI(t, g, owner)
			if len(list.Groups) != 1 || list.Groups[0].ID != created.ID || list.Groups[0].Role != "owner" || list.Groups[0].Name != "Platform" {
				t.Fatalf("groups list = %+v, want only created group with owner role", list)
			}
			if tc.personalTenant {
				personalID := ""
				if err := db.DB.QueryRow(`SELECT t.id::text FROM tenants t JOIN memberships m ON m.tenant_id = t.id WHERE t.kind = 'personal' AND m.user_id = $1::uuid`, ownerID).Scan(&personalID); err != nil {
					t.Fatal(err)
				}
				if personalID == created.ID || personalID == "" {
					t.Fatal("personal tenant id was not distinct from group id")
				}
				for _, item := range list.Groups {
					if item.ID == personalID {
						t.Fatalf("personal tenant leaked into group list: %+v", list.Groups)
					}
				}
			}

			// A different session cannot create or list the owner's group, even
			// when it spoofs the owner's identity headers.
			other, otherToken := loginGroupSubject(t, g, provider, "user-2")
			otherList := listGroupsThroughAPI(t, g, other)
			if len(otherList.Groups) != 0 {
				t.Fatalf("other user sees %+v, want no groups", otherList.Groups)
			}
			spoofedMutation := groupMutationHeaders(g.origin, otherToken)
			spoofedMutation["X-User"] = "user-1"
			spoofedMutation["X-Forwarded-User"] = "user-1"
			resp, body = g.doGroupJSON(other, http.MethodPost, "/v1/groups", groupNameRequestBody(t, "Injected"), spoofedMutation)
			requireGroupProblem(t, resp, body, http.StatusForbidden, "forbidden")
			if n := db.count(t, `SELECT count(*) FROM tenants WHERE kind = 'group'`); n != 1 {
				t.Fatalf("denied creation changed group count to %d", n)
			}
			g.assertNoSecretInLogs()
		})
	}
}

func TestManagedGroupLifecycleRolesAndArchivedRefusal(t *testing.T) {
	g, db, provider := startGroupsGateway(t, groupsGatewayOptions{policy: "both", allowedCreators: []string{"user-1"}})

	owner, ownerToken := loginGroupSubject(t, g, provider, "user-1")
	group := createGroupThroughAPI(t, g, owner, ownerToken, "Platform")
	issuer := provider.issuer()
	ownerID := groupUserID(t, db, issuer, "user-1")

	admin, adminToken := loginGroupSubject(t, g, provider, "user-2")
	reader, readerToken := loginGroupSubject(t, g, provider, "user-3")
	outsider, outsiderToken := loginGroupSubject(t, g, provider, "user-4")
	addGroupMembership(t, db, group.ID, groupUserID(t, db, issuer, "user-2"), "admin")
	addGroupMembership(t, db, group.ID, groupUserID(t, db, issuer, "user-3"), "reader")

	// Listing reflects each caller's own role and never discloses other groups.
	for _, tc := range []struct {
		name string
		c    *http.Client
		role string
	}{
		{"owner", owner, "owner"},
		{"admin", admin, "admin"},
		{"reader", reader, "reader"},
	} {
		list := listGroupsThroughAPI(t, g, tc.c)
		if len(list.Groups) != 1 || list.Groups[0].ID != group.ID || list.Groups[0].Role != tc.role {
			t.Fatalf("%s list = %+v, want group with role %s", tc.name, list.Groups, tc.role)
		}
	}
	if list := listGroupsThroughAPI(t, g, outsider); len(list.Groups) != 0 {
		t.Fatalf("outsider sees groups: %+v", list.Groups)
	}

	// Rename: owner and admin may rename; reader is refused; outsiders and
	// personal tenants are indistinguishable from unknown groups.
	for _, tc := range []struct {
		name   string
		c      *http.Client
		token  string
		path   string
		status int
		code   string
		body   string
	}{
		{"owner renames", owner, ownerToken, group.ID, http.StatusOK, "", "Owner Rename"},
		{"admin renames", admin, adminToken, group.ID, http.StatusOK, "", "Admin Rename"},
		{"reader cannot rename", reader, readerToken, group.ID, http.StatusForbidden, "forbidden", "Reader Rename"},
		{"outsider rename is hidden", outsider, outsiderToken, group.ID, http.StatusNotFound, "not_found", "Outsider Rename"},
		{"unknown group is hidden", outsider, outsiderToken, "11111111-2222-4333-8444-555555555555", http.StatusNotFound, "not_found", "Unknown Rename"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := g.doGroupJSON(tc.c, http.MethodPatch, "/v1/groups/"+tc.path, groupNameRequestBody(t, tc.body), groupMutationHeaders(g.origin, tc.token))
			if tc.status == http.StatusOK {
				var renamed groupTestResponse
				if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &renamed) != nil {
					t.Fatalf("PATCH = %d %s, want 200", resp.StatusCode, body)
				}
				if renamed.ID != group.ID || renamed.Name != tc.body {
					t.Fatalf("renamed group = %+v, want stable id %s and name %q", renamed, group.ID, tc.body)
				}
				return
			}
			requireGroupProblem(t, resp, body, tc.status, tc.code)
		})
	}

	// Personal tenant is not a group and must be hidden like an unknown group.
	var personalID string
	if err := db.DB.QueryRow(`SELECT t.id::text FROM tenants t JOIN memberships m ON m.tenant_id = t.id WHERE t.kind = 'personal' AND m.user_id = $1::uuid`, ownerID).Scan(&personalID); err != nil {
		t.Fatal(err)
	}
	resp, body := g.doGroupJSON(owner, http.MethodPatch, "/v1/groups/"+personalID, groupNameRequestBody(t, "Not A Group"), groupMutationHeaders(g.origin, ownerToken))
	requireGroupProblem(t, resp, body, http.StatusNotFound, "not_found")

	// Archive: only the owner may archive; admins, readers and outsiders are
	// refused. The owner may re-archive idempotently.
	for _, tc := range []struct {
		name   string
		c      *http.Client
		token  string
		path   string
		status int
		code   string
	}{
		{"admin cannot archive", admin, adminToken, group.ID, http.StatusForbidden, "forbidden"},
		{"reader cannot archive", reader, readerToken, group.ID, http.StatusForbidden, "forbidden"},
		{"outsider archive is hidden", outsider, outsiderToken, group.ID, http.StatusNotFound, "not_found"},
		{"unknown group archive is hidden", outsider, outsiderToken, "22222222-3333-4444-8555-666666666666", http.StatusNotFound, "not_found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := g.doGroupJSON(tc.c, http.MethodDelete, "/v1/groups/"+tc.path, "", groupMutationHeaders(g.origin, tc.token))
			requireGroupProblem(t, resp, body, tc.status, tc.code)
		})
	}
	if n := db.count(t, `SELECT count(*) FROM tenants WHERE id = $1::uuid AND archived_at IS NULL`, group.ID); n != 1 {
		t.Fatal("a refused archive changed the group lifecycle")
	}

	resp, body = g.doGroupJSON(owner, http.MethodDelete, "/v1/groups/"+group.ID, "", groupMutationHeaders(g.origin, ownerToken))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner archive = %d %s, want 200", resp.StatusCode, body)
	}
	var archived groupTestResponse
	if err := json.Unmarshal(body, &archived); err != nil || !archived.Archived || archived.ArchivedAt == nil || archived.ID != group.ID {
		t.Fatalf("archived group = %s", body)
	}
	firstArchivedAt := *archived.ArchivedAt
	resp, body = g.doGroupJSON(owner, http.MethodDelete, "/v1/groups/"+group.ID, "", groupMutationHeaders(g.origin, ownerToken))
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &archived) != nil || !archived.Archived || archived.ArchivedAt == nil || *archived.ArchivedAt != firstArchivedAt {
		t.Fatalf("idempotent archive = %d %s, want same archived_at %s", resp.StatusCode, body, firstArchivedAt)
	}

	// Archived groups refuse rename, remain visible in lists with archived=true,
	// and cannot be created by an unauthorized role.
	resp, body = g.doGroupJSON(owner, http.MethodPatch, "/v1/groups/"+group.ID, groupNameRequestBody(t, "After Archive"), groupMutationHeaders(g.origin, ownerToken))
	requireGroupProblem(t, resp, body, http.StatusConflict, "archived")
	list := listGroupsThroughAPI(t, g, owner)
	if len(list.Groups) != 1 || !list.Groups[0].Archived || list.Groups[0].ArchivedAt == nil || list.Groups[0].Name != "Admin Rename" {
		t.Fatalf("list after archive = %+v, want archived group with unchanged name", list.Groups)
	}
	resp, body = g.doGroupJSON(admin, http.MethodPost, "/v1/groups", groupNameRequestBody(t, "Unauthorized"), groupMutationHeaders(g.origin, adminToken))
	requireGroupProblem(t, resp, body, http.StatusForbidden, "forbidden")
	if n := db.count(t, `SELECT count(*) FROM tenants WHERE kind = 'group'`); n != 1 {
		t.Fatalf("group tenants = %d, want 1 after denied creation", n)
	}
	g.assertNoSecretInLogs()
}

func TestManagedGroupMutationsRequireSessionOriginAndCSRF(t *testing.T) {
	g, db, provider := startGroupsGateway(t, groupsGatewayOptions{policy: "both", allowedCreators: []string{"user-1"}})
	owner, token := loginGroupSubject(t, g, provider, "user-1")
	createBody := groupNameRequestBody(t, "Platform")

	t.Run("anonymous mutation is unauthenticated before CSRF", func(t *testing.T) {
		resp, body := g.doGroupJSON(g.browser(), http.MethodPost, "/v1/groups", createBody, groupMutationHeaders(g.origin, "not-a-session-token"))
		requireGroupProblem(t, resp, body, http.StatusUnauthorized, "unauthenticated")
		if got := resp.Header.Get("WWW-Authenticate"); got != `Session realm="canvas"` {
			t.Fatalf("WWW-Authenticate = %q, want Session challenge", got)
		}
		if n := db.count(t, `SELECT count(*) FROM tenants WHERE kind = 'group'`); n != 0 {
			t.Fatalf("anonymous mutation wrote %d group tenants", n)
		}
	})

	for _, tc := range []struct {
		name    string
		headers map[string]string
		code    string
	}{
		{
			name:    "missing CSRF token",
			headers: map[string]string{"Content-Type": "application/json", "Origin": g.origin},
			code:    "invalid_csrf_token",
		},
		{
			name: "wrong CSRF token",
			headers: map[string]string{
				"Content-Type": "application/json", "Origin": g.origin, session.CSRFHeader: "wrong-" + token,
			},
			code: "invalid_csrf_token",
		},
		{
			name:    "disallowed origin",
			headers: map[string]string{"Content-Type": "application/json", "Origin": "https://evil.example", session.CSRFHeader: token},
			code:    "origin_not_allowed",
		},
		{
			name:    "missing origin",
			headers: map[string]string{"Content-Type": "application/json", session.CSRFHeader: token},
			code:    "origin_not_allowed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := g.doGroupJSON(owner, http.MethodPost, "/v1/groups", createBody, tc.headers)
			requireSessionProblem(t, resp, body, http.StatusForbidden, tc.code)
			if n := db.count(t, `SELECT count(*) FROM tenants WHERE kind = 'group'`); n != 0 {
				t.Fatalf("refused creation wrote %d group tenants", n)
			}
		})
	}

	// Correct session-bound CSRF and allowed Origin permit the mutation.
	group := createGroupThroughAPI(t, g, owner, token, "Platform")

	for _, tc := range []struct {
		name    string
		method  string
		path    string
		body    string
		headers map[string]string
		code    string
	}{
		{
			name:    "rename without CSRF",
			method:  http.MethodPatch,
			path:    "/v1/groups/" + group.ID,
			body:    groupNameRequestBody(t, "Renamed"),
			headers: map[string]string{"Content-Type": "application/json", "Origin": g.origin},
			code:    "invalid_csrf_token",
		},
		{
			name:    "archive without CSRF",
			method:  http.MethodDelete,
			path:    "/v1/groups/" + group.ID,
			headers: map[string]string{"Origin": g.origin},
			code:    "invalid_csrf_token",
		},
		{
			name:    "archive from disallowed origin",
			method:  http.MethodDelete,
			path:    "/v1/groups/" + group.ID,
			headers: map[string]string{"Origin": "https://evil.example", session.CSRFHeader: token},
			code:    "origin_not_allowed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := g.doGroupJSON(owner, tc.method, tc.path, tc.body, tc.headers)
			requireSessionProblem(t, resp, body, http.StatusForbidden, tc.code)
		})
	}
	if n := db.count(t, `SELECT count(*) FROM tenants WHERE id = $1::uuid AND name = 'Platform' AND archived_at IS NULL`, group.ID); n != 1 {
		t.Fatal("refused mutations changed the group")
	}

	renameResp, renameBody := g.doGroupJSON(owner, http.MethodPatch, "/v1/groups/"+group.ID, groupNameRequestBody(t, "Renamed"), groupMutationHeaders(g.origin, token))
	if renameResp.StatusCode != http.StatusOK {
		t.Fatalf("valid rename = %d %s, want 200", renameResp.StatusCode, renameBody)
	}
	archiveResp, archiveBody := g.doGroupJSON(owner, http.MethodDelete, "/v1/groups/"+group.ID, "", groupMutationHeaders(g.origin, token))
	if archiveResp.StatusCode != http.StatusOK {
		t.Fatalf("valid archive = %d %s, want 200", archiveResp.StatusCode, archiveBody)
	}
	g.assertNoSecretInLogs()
}

func TestManagedGroupListAndRenameUseEffectiveSyncedRoles(t *testing.T) {
	var team string
	g, db, provider := startGroupsGateway(t, groupsGatewayOptions{
		policy: "both",
		prepare: func(db testDatabase, p *fakeProvider) {
			if _, err := db.DB.Exec(readMigration(t, "0011_group_sync.up.sql")); err != nil {
				t.Fatal(err)
			}
			if err := db.DB.QueryRow(`WITH account AS (INSERT INTO users DEFAULT VALUES RETURNING id),
 ref AS (INSERT INTO external_references(user_id,issuer,subject) SELECT id,$1,'owner' FROM account RETURNING user_id),
 team AS (INSERT INTO tenants(kind,name) VALUES ('group','Synced') RETURNING id)
 INSERT INTO memberships(tenant_id,user_id,role) SELECT team.id,ref.user_id,'owner' FROM team,ref RETURNING tenant_id::text`, p.issuer()).Scan(&team); err != nil {
				t.Fatal(err)
			}
		},
		configure: func(env map[string]string, p *fakeProvider) {
			env["GATEWAY_GROUP_MAPPINGS"] = `[["` + p.issuer() + `","/team-a","` + team + `","admin"]]`
		},
	})

	// Without the mapped IdP group the account has no effective membership.
	provider.loginAs("user-1")
	plain := g.browser()
	g.login(plain)
	if list := listGroupsThroughAPI(t, g, plain); len(list.Groups) != 0 {
		t.Fatalf("unmapped account sees %+v, want no groups", list.Groups)
	}

	// The synchronised grant is the only source of the admin role: no manual
	// membership row exists, yet the group is listed and may be renamed.
	provider.loginAs("user-2", "/team-a")
	synced := g.browser()
	g.login(synced)
	list := listGroupsThroughAPI(t, g, synced)
	if len(list.Groups) != 1 || list.Groups[0].ID != team || list.Groups[0].Role != "admin" {
		t.Fatalf("synced list = %+v, want group %s with effective role admin", list.Groups, team)
	}
	if n := db.count(t, `SELECT count(*) FROM memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, team, groupUserID(t, db, provider.issuer(), "user-2")); n != 0 {
		t.Fatalf("manual memberships of the synced account = %d, want the role to come from the sync only", n)
	}
	resp, body := g.doGroupJSON(synced, http.MethodPatch, "/v1/groups/"+team, groupNameRequestBody(t, "Renamed"), groupMutationHeaders(g.origin, g.csrf(synced)))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rename by synced admin = %d %s, want 200", resp.StatusCode, body)
	}
	resp, body = g.doGroupJSON(synced, http.MethodDelete, "/v1/groups/"+team, "", groupMutationHeaders(g.origin, g.csrf(synced)))
	requireGroupProblem(t, resp, body, http.StatusForbidden, "forbidden")
	g.assertNoSecretInLogs()
}
