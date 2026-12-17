package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

const (
	tenantA = "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	tenantB = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
)

var alice = httpapi.Identity{Issuer: "https://idp.example/realms/canvas", Subject: "alice"}

// fakes -------------------------------------------------------------------

type authFunc func(*http.Request) (httpapi.Identity, error)

func (f authFunc) Authenticate(r *http.Request) (httpapi.Identity, error) { return f(r) }

type authorizeFunc func(httpapi.Identity, tenant.ID) error

func (f authorizeFunc) Authorize(_ context.Context, id httpapi.Identity, t tenant.ID) error {
	return f(id, t)
}

type catalogFunc func(httpapi.Identity, tenant.ID) ([]httpapi.Agent, error)

func (f catalogFunc) ListAgents(_ context.Context, id httpapi.Identity, t tenant.ID) ([]httpapi.Agent, error) {
	return f(id, t)
}

type checkFunc func() error

func (f checkFunc) Check(context.Context) error { return f() }

type fixture struct {
	authenticate authFunc
	authorize    authorizeFunc
	catalog      catalogFunc
	checks       map[string]httpapi.Checker

	catalogCalls []catalogCall
}

type catalogCall struct {
	id     httpapi.Identity
	tenant string
}

// newFixture returns a fully working gateway: alice is authenticated and a
// member of tenantA only, and kagent lists one agent.
func newFixture() *fixture {
	f := &fixture{}
	f.authenticate = func(r *http.Request) (httpapi.Identity, error) {
		if r.Header.Get("X-Test-Session") == "alice" {
			return alice, nil
		}
		return httpapi.Identity{}, httpapi.ErrUnauthenticated
	}
	f.authorize = func(id httpapi.Identity, t tenant.ID) error {
		if id == alice && t.String() == tenantA {
			return nil
		}
		return httpapi.ErrForbidden
	}
	f.catalog = func(id httpapi.Identity, t tenant.ID) ([]httpapi.Agent, error) {
		f.catalogCalls = append(f.catalogCalls, catalogCall{id, t.String()})
		return []httpapi.Agent{{ID: "kagent/helper", Name: "Helper"}}, nil
	}
	f.checks = map[string]httpapi.Checker{"kagent": checkFunc(func() error { return nil })}
	return f
}

func (f *fixture) handler(t *testing.T) http.Handler {
	t.Helper()
	h, err := httpapi.New(httpapi.Deps{
		Authenticator: f.authenticate,
		Authorizer:    f.authorize,
		Catalog:       f.catalog,
		Checks:        f.checks,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h
}

type response struct {
	status  int
	header  http.Header
	body    []byte
	problem httpapi.Problem
}

func do(t *testing.T, h http.Handler, method, target string, headers map[string]string) response {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	res := rec.Result()
	r := response{status: res.StatusCode, header: res.Header, body: rec.Body.Bytes()}
	if strings.HasPrefix(res.Header.Get("Content-Type"), "application/problem+json") {
		if err := json.Unmarshal(r.body, &r.problem); err != nil {
			t.Fatalf("invalid problem body %q: %v", r.body, err)
		}
	}
	return r
}

var asAlice = map[string]string{"X-Test-Session": "alice"}

func agentsPath(id string) string { return "/v1/tenants/" + id + "/agents" }

// construction ----------------------------------------------------------

func TestNewRefusesIncompleteDependencies(t *testing.T) {
	full := func() httpapi.Deps {
		f := newFixture()
		return httpapi.Deps{Authenticator: f.authenticate, Authorizer: f.authorize, Catalog: f.catalog, Checks: f.checks}
	}
	cases := map[string]func(*httpapi.Deps){
		"no authenticator": func(d *httpapi.Deps) { d.Authenticator = nil },
		"no authorizer":    func(d *httpapi.Deps) { d.Authorizer = nil },
		"no catalog":       func(d *httpapi.Deps) { d.Catalog = nil },
		"no readiness":     func(d *httpapi.Deps) { d.Checks = nil },
		"nil check":        func(d *httpapi.Deps) { d.Checks = map[string]httpapi.Checker{"kagent": nil} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			deps := full()
			mutate(&deps)
			h, err := httpapi.New(deps)
			if err == nil || h != nil {
				t.Fatalf("New = (%v, %v), want a refusal and no handler", h, err)
			}
		})
	}
}

// business route: 200 / 400 / 401 / 403 / 503 ---------------------------

func TestListAgentsReturnsTheSelectedTenantsAgents(t *testing.T) {
	f := newFixture()
	res := do(t, f.handler(t), http.MethodGet, agentsPath(tenantA), asAlice)

	if res.status != http.StatusOK {
		t.Fatalf("status = %d, body %s", res.status, res.body)
	}
	var got struct {
		TenantID string          `json:"tenant_id"`
		Agents   []httpapi.Agent `json:"agents"`
	}
	if err := json.Unmarshal(res.body, &got); err != nil {
		t.Fatal(err)
	}
	if got.TenantID != tenantA || len(got.Agents) != 1 || got.Agents[0].ID != "kagent/helper" {
		t.Fatalf("unexpected body: %s", res.body)
	}
	if len(f.catalogCalls) != 1 || f.catalogCalls[0] != (catalogCall{alice, tenantA}) {
		t.Fatalf("catalog calls = %+v, want one call for alice in tenant A", f.catalogCalls)
	}
}

func TestListAgentsEncodesAnEmptyCatalogAsAnEmptyArray(t *testing.T) {
	f := newFixture()
	f.catalog = func(httpapi.Identity, tenant.ID) ([]httpapi.Agent, error) { return nil, nil }
	res := do(t, f.handler(t), http.MethodGet, agentsPath(tenantA), asAlice)

	if res.status != http.StatusOK || !strings.Contains(string(res.body), `"agents":[]`) {
		t.Fatalf("status = %d, body %s", res.status, res.body)
	}
}

func TestBusinessRouteFailuresAreProblemDetailsFromTheServer(t *testing.T) {
	type tc struct {
		name   string
		mutate func(*fixture)
		path   string
		header map[string]string
		status int
		code   string
	}
	cases := []tc{
		{name: "no credentials", path: agentsPath(tenantA), status: 401, code: "unauthenticated"},
		{name: "unknown session", path: agentsPath(tenantA), header: map[string]string{"X-Test-Session": "mallory"}, status: 401, code: "unauthenticated"},
		{name: "tenant not allowed", path: agentsPath(tenantB), header: asAlice, status: 403, code: "forbidden"},
		{name: "tenant syntax", path: agentsPath("personal"), header: asAlice, status: 400, code: "invalid_tenant"},
		{name: "uppercase tenant", path: agentsPath(strings.ToUpper(tenantA)), header: asAlice, status: 400, code: "invalid_tenant"},
		{
			name: "identity provider down", path: agentsPath(tenantA), header: asAlice, status: 503, code: "unavailable",
			mutate: func(f *fixture) {
				f.authenticate = func(*http.Request) (httpapi.Identity, error) { return httpapi.Identity{}, httpapi.ErrUnavailable }
			},
		},
		{
			name: "tenant authorizer down", path: agentsPath(tenantA), header: asAlice, status: 503, code: "unavailable",
			mutate: func(f *fixture) {
				f.authorize = func(httpapi.Identity, tenant.ID) error { return httpapi.ErrUnavailable }
			},
		},
		{
			name: "kagent down", path: agentsPath(tenantA), header: asAlice, status: 503, code: "unavailable",
			mutate: func(f *fixture) {
				f.catalog = func(httpapi.Identity, tenant.ID) ([]httpapi.Agent, error) { return nil, httpapi.ErrUnavailable }
			},
		},
		{
			name: "unclassified kagent error fails closed", path: agentsPath(tenantA), header: asAlice, status: 503, code: "unavailable",
			mutate: func(f *fixture) {
				f.catalog = func(httpapi.Identity, tenant.ID) ([]httpapi.Agent, error) {
					return nil, errors.New("dial tcp 10.0.0.7:8083: secret-token-in-error")
				}
			},
		},
		{
			name: "unclassified authenticator error fails closed", path: agentsPath(tenantA), header: asAlice, status: 503, code: "unavailable",
			mutate: func(f *fixture) {
				f.authenticate = func(*http.Request) (httpapi.Identity, error) { return httpapi.Identity{}, errors.New("boom") }
			},
		},
		{
			name: "unclassified authorizer error does not grant access", path: agentsPath(tenantA), header: asAlice, status: 503, code: "unavailable",
			mutate: func(f *fixture) { f.authorize = func(httpapi.Identity, tenant.ID) error { return errors.New("boom") } },
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture()
			if c.mutate != nil {
				c.mutate(f)
			}
			res := do(t, f.handler(t), http.MethodGet, c.path, c.header)

			if res.status != c.status || res.problem.Code != c.code || res.problem.Status != c.status {
				t.Fatalf("got %d %+v, want %d %s (body %s)", res.status, res.problem, c.status, c.code, res.body)
			}
			if ct := res.header.Get("Content-Type"); ct != "application/problem+json" {
				t.Errorf("Content-Type = %q", ct)
			}
			if res.problem.RequestID == "" || res.header.Get("X-Request-Id") != res.problem.RequestID {
				t.Errorf("request id missing or inconsistent: header %q body %q", res.header.Get("X-Request-Id"), res.problem.RequestID)
			}
			if strings.Contains(string(res.body), "secret-token") || strings.Contains(string(res.body), "10.0.0.7") {
				t.Errorf("problem body leaks upstream error text: %s", res.body)
			}
			if c.status != http.StatusOK && len(f.catalogCalls) != 0 {
				t.Errorf("kagent was queried despite a %d decision", c.status)
			}
		})
	}
}

func TestNoUpstreamQueryWithoutAuthenticationAndTenantAuthorization(t *testing.T) {
	f := newFixture()
	authorizeCalled := false
	f.authorize = func(httpapi.Identity, tenant.ID) error { authorizeCalled = true; return httpapi.ErrForbidden }

	do(t, f.handler(t), http.MethodGet, agentsPath(tenantA), nil)
	if authorizeCalled || len(f.catalogCalls) != 0 {
		t.Fatal("authorizer or kagent reached for an unauthenticated request")
	}

	do(t, f.handler(t), http.MethodGet, agentsPath(tenantA), asAlice)
	if !authorizeCalled || len(f.catalogCalls) != 0 {
		t.Fatalf("authorizeCalled=%v catalogCalls=%d, want authorizer consulted and kagent untouched on 403", authorizeCalled, len(f.catalogCalls))
	}
}

// trust boundary ------------------------------------------------------------

func TestBrowserSuppliedIdentityAndTargetHeadersAreNeverTrusted(t *testing.T) {
	spoofed := map[string]string{
		"X-User":                    "alice",
		"X-Forwarded-User":          "alice",
		"X-Forwarded-Email":         "alice@example.test",
		"X-Auth-Request-User":       "alice",
		"X-Remote-User":             "alice",
		"X-Tenant-Id":               tenantA,
		"X-Kagent-Url":              "http://attacker.invalid",
		"X-Forwarded-Host":          "attacker.invalid",
		"Authorization":             "Bearer forged",
		"X-Gateway-Kagent-Endpoint": "http://attacker.invalid",
	}
	t.Run("headers alone never authenticate", func(t *testing.T) {
		res := do(t, newFixture().handler(t), http.MethodGet, agentsPath(tenantA), spoofed)
		if res.status != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", res.status)
		}
	})
	t.Run("the path alone selects the tenant and the authenticator alone the identity", func(t *testing.T) {
		f := newFixture()
		headers := map[string]string{"X-Test-Session": "alice", "X-User": "mallory", "X-Tenant-Id": tenantB}
		res := do(t, f.handler(t), http.MethodGet, agentsPath(tenantA), headers)
		if res.status != http.StatusOK {
			t.Fatalf("status = %d, body %s", res.status, res.body)
		}
		if len(f.catalogCalls) != 1 || f.catalogCalls[0] != (catalogCall{alice, tenantA}) {
			t.Fatalf("catalog called with %+v, want alice in tenant A regardless of spoofed headers", f.catalogCalls)
		}
	})
	t.Run("query parameters cannot select a tenant or a destination", func(t *testing.T) {
		f := newFixture()
		res := do(t, f.handler(t), http.MethodGet, agentsPath(tenantB)+"?tenant_id="+tenantA+"&kagent_url=http://attacker.invalid", asAlice)
		if res.status != http.StatusForbidden || len(f.catalogCalls) != 0 {
			t.Fatalf("status = %d, catalog calls %d", res.status, len(f.catalogCalls))
		}
	})
	t.Run("inbound request ids are ignored", func(t *testing.T) {
		res := do(t, newFixture().handler(t), http.MethodGet, agentsPath(tenantA), map[string]string{"X-Request-Id": "attacker-chosen"})
		if res.problem.RequestID == "" || res.problem.RequestID == "attacker-chosen" {
			t.Fatalf("request id = %q", res.problem.RequestID)
		}
	})
}

func TestEveryResponseIsUncacheableAndNotSniffable(t *testing.T) {
	h := newFixture().handler(t)
	for _, target := range []string{"/healthz", "/readyz", "/v1/openapi.json", agentsPath(tenantA), "/nope"} {
		res := do(t, h, http.MethodGet, target, asAlice)
		if res.header.Get("Cache-Control") != "no-store" || res.header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: Cache-Control=%q nosniff=%q", target, res.header.Get("Cache-Control"), res.header.Get("X-Content-Type-Options"))
		}
	}
}

func TestUnknownRoutesAndMethodsAreProblemDetails(t *testing.T) {
	h := newFixture().handler(t)

	res := do(t, h, http.MethodGet, "/v1/tenants/"+tenantA+"/files", asAlice)
	if res.status != http.StatusNotFound || res.problem.Code != "not_found" {
		t.Fatalf("unknown route: %d %+v", res.status, res.problem)
	}
	for _, target := range []string{agentsPath(tenantA), "/healthz", "/readyz", "/v1/openapi.json"} {
		res = do(t, h, http.MethodPost, target, asAlice)
		if res.status != http.StatusMethodNotAllowed || res.problem.Code != "method_not_allowed" || res.header.Get("Allow") != "GET, HEAD" {
			t.Errorf("POST %s: %d %+v Allow=%q", target, res.status, res.problem, res.header.Get("Allow"))
		}
	}
}

// probes --------------------------------------------------------------------

func TestLivenessNeverDependsOnDependencies(t *testing.T) {
	f := newFixture()
	f.checks = map[string]httpapi.Checker{"kagent": checkFunc(func() error { return httpapi.ErrUnavailable })}
	res := do(t, f.handler(t), http.MethodGet, "/healthz", nil)

	if res.status != http.StatusOK || strings.TrimSpace(string(res.body)) != `{"status":"ok"}` {
		t.Fatalf("%d %s", res.status, res.body)
	}
}

func TestReadinessReportsFailingChecksByNameOnly(t *testing.T) {
	f := newFixture()
	f.checks = map[string]httpapi.Checker{
		"oidc":   checkFunc(func() error { return errors.New("dial tcp 10.0.0.7: secret") }),
		"kagent": checkFunc(func() error { return httpapi.ErrUnavailable }),
		"tenant": checkFunc(func() error { return nil }),
	}
	res := do(t, f.handler(t), http.MethodGet, "/readyz", nil)

	if res.status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", res.status)
	}
	if got := strings.TrimSpace(string(res.body)); got != `{"status":"unavailable","failing":["kagent","oidc"]}` {
		t.Fatalf("body = %s", got)
	}

	f.checks = map[string]httpapi.Checker{"kagent": checkFunc(func() error { return nil })}
	res = do(t, f.handler(t), http.MethodGet, "/readyz", nil)
	if res.status != http.StatusOK || strings.TrimSpace(string(res.body)) != `{"status":"ready"}` {
		t.Fatalf("%d %s", res.status, res.body)
	}
}

// fail-closed defaults ---------------------------------------------------------

func TestUnwiredDependenciesKeepEveryBusinessRouteClosedAndNeverReady(t *testing.T) {
	u := httpapi.Unwired{}
	h, err := httpapi.New(httpapi.Deps{
		Authenticator: u, Authorizer: u, Catalog: u,
		Checks: map[string]httpapi.Checker{"identity": u},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, headers := range []map[string]string{nil, asAlice, {"X-User": "alice", "Authorization": "Bearer x"}} {
		res := do(t, h, http.MethodGet, agentsPath(tenantA), headers)
		if res.status != http.StatusServiceUnavailable || res.problem.Code != "unavailable" {
			t.Fatalf("business route: %d %+v", res.status, res.problem)
		}
	}
	if res := do(t, h, http.MethodGet, "/readyz", nil); res.status != http.StatusServiceUnavailable {
		t.Fatalf("readyz = %d, want 503 while dependencies are unwired", res.status)
	}
	if res := do(t, h, http.MethodGet, "/healthz", nil); res.status != http.StatusOK {
		t.Fatalf("healthz = %d", res.status)
	}
}

// observability ---------------------------------------------------------------

func TestAccessLogCarriesOutcomeButNeverCredentialsOrUpstreamText(t *testing.T) {
	var buf bytes.Buffer
	f := newFixture()
	f.catalog = func(httpapi.Identity, tenant.ID) ([]httpapi.Agent, error) {
		return nil, errors.New("dial tcp 10.0.0.7: secret-token-in-error")
	}
	h, err := httpapi.New(httpapi.Deps{
		Authenticator: f.authenticate, Authorizer: f.authorize, Catalog: f.catalog, Checks: f.checks,
		Logger: slog.New(slog.NewTextHandler(&buf, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	res := do(t, h, http.MethodGet, agentsPath(tenantA), map[string]string{
		"X-Test-Session": "alice", "Authorization": "Bearer forged-token", "Cookie": "sid=cookie-value",
	})

	log := buf.String()
	for _, want := range []string{"status=503", "request_id=" + res.problem.RequestID, "GET /v1/tenants/{tenant_id}/agents"} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q: %s", want, log)
		}
	}
	for _, leak := range []string{"forged-token", "cookie-value", "secret-token", "10.0.0.7", "alice"} {
		if strings.Contains(log, leak) {
			t.Errorf("log leaks %q: %s", leak, log)
		}
	}
}
