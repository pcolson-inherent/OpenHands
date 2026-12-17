package httpapi_test

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/api"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// spec is the subset of the OpenAPI document the contract test reads.
type spec struct {
	Info struct {
		Version string `json:"version"`
	} `json:"info"`
	Paths map[string]map[string]struct {
		Security  []map[string][]string `json:"security"`
		Responses map[string]struct {
			Ref string `json:"$ref"`
		} `json:"responses"`
	} `json:"paths"`
	Components struct {
		Parameters struct {
			TenantID struct {
				Schema struct {
					Not struct{ Const string }
				}
			} `json:"TenantId"`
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

// Each scenario drives the real handler for one documented response, so the
// document and the implementation cannot drift apart.
func TestImplementationHonoursEveryDocumentedResponseAndNothingElse(t *testing.T) {
	s := loadSpec(t)

	type scenario struct {
		path    string // documented path template
		target  string // concrete request target
		mutate  func(*fixture)
		headers map[string]string
	}
	agents := "/v1/tenants/{tenant_id}/agents"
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
		f := newFixture()
		if sc.mutate != nil {
			sc.mutate(f)
		}
		res := do(t, f.handler(t), http.MethodGet, sc.target, sc.headers)

		key := "GET " + sc.path + " " + strconv.Itoa(res.status)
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
	}
	for key := range documented {
		if !produced[key] {
			t.Errorf("contract documents %s but no scenario exercises it", key)
		}
	}
	for _, want := range []string{"invalid_tenant", "unauthenticated", "forbidden", "unavailable"} {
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
