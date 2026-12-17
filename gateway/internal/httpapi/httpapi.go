// Package httpapi implements the managed-mode gateway HTTP contract described
// by api/openapi.json.
//
// Trust model: the server alone establishes identity (Authenticator), decides
// whether that identity may act in the tenant named in the request path
// (Authorizer) and reaches kagent (Catalog). No header, query parameter or
// body field supplied by a browser is read as identity, tenant or destination.
// Every dependency failure ends in an explicit 503: there is no fallback.
package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/api"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Sentinel outcomes ports use to tell the HTTP layer what to answer. Any other
// error is treated as ErrUnavailable so that an unclassified failure can never
// grant access.
var (
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
)

// Identity is a server-verified user, identified by issuer and subject.
type Identity struct {
	Issuer  string
	Subject string
}

// Agent is an agent a caller may use.
type Agent struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Authenticator establishes the caller identity from server-verified material
// (for example a server-side session). It returns ErrUnauthenticated when
// there is none.
type Authenticator interface {
	Authenticate(r *http.Request) (Identity, error)
}

// Authorizer decides whether an identity may act in a tenant. It returns
// ErrForbidden for a refusal, including for a tenant that does not exist.
type Authorizer interface {
	Authorize(ctx context.Context, id Identity, t tenant.ID) error
}

// Catalog lists the agents of a tenant through kagent. The kagent destination
// belongs to its implementation and is never a request input.
type Catalog interface {
	ListAgents(ctx context.Context, id Identity, t tenant.ID) ([]Agent, error)
}

// Checker reports whether one readiness dependency is usable.
type Checker interface {
	Check(ctx context.Context) error
}

// Deps are the collaborators of the gateway. All are required.
type Deps struct {
	Authenticator Authenticator
	Authorizer    Authorizer
	Catalog       Catalog
	// Checks are the named readiness dependencies; at least one is required.
	Checks map[string]Checker
	// Logger receives one access line per request. Optional.
	Logger *slog.Logger
}

// Unwired is the fail-closed placeholder for a dependency that is not
// implemented yet. Every call, including its readiness check, reports
// ErrUnavailable, so a gateway built from it serves no business route and
// never reports ready.
type Unwired struct{}

func (Unwired) Authenticate(*http.Request) (Identity, error) { return Identity{}, ErrUnavailable }
func (Unwired) Authorize(context.Context, Identity, tenant.ID) error {
	return ErrUnavailable
}
func (Unwired) ListAgents(context.Context, Identity, tenant.ID) ([]Agent, error) {
	return nil, ErrUnavailable
}
func (Unwired) Check(context.Context) error { return ErrUnavailable }

// Problem is the RFC 9457 error body.
type Problem struct {
	Code      string `json:"code"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	RequestID string `json:"request_id"`
}

var problemTitles = map[string]string{
	"invalid_tenant":     "Invalid tenant identifier",
	"unauthenticated":    "Authentication required",
	"forbidden":          "Access to this tenant is not allowed",
	"unavailable":        "Service unavailable",
	"not_found":          "Not found",
	"method_not_allowed": "Method not allowed",
}

type server struct {
	deps Deps
	mux  *http.ServeMux
	log  *slog.Logger
}

// New builds the gateway handler. It refuses to build, returning no handler,
// when a dependency is missing so a misconfigured gateway serves nothing.
func New(deps Deps) (http.Handler, error) {
	switch {
	case deps.Authenticator == nil:
		return nil, errors.New("httpapi: authenticator is required")
	case deps.Authorizer == nil:
		return nil, errors.New("httpapi: authorizer is required")
	case deps.Catalog == nil:
		return nil, errors.New("httpapi: catalog is required")
	case len(deps.Checks) == 0:
		return nil, errors.New("httpapi: at least one readiness check is required")
	}
	for name, c := range deps.Checks {
		if c == nil {
			return nil, fmt.Errorf("httpapi: readiness check %q is nil", name)
		}
	}
	s := &server{deps: deps, mux: http.NewServeMux(), log: deps.Logger}
	if s.log == nil {
		s.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s.mux.HandleFunc("/healthz", getOnly(s.liveness))
	s.mux.HandleFunc("/readyz", getOnly(s.readiness))
	s.mux.HandleFunc("/v1/openapi.json", getOnly(s.openAPI))
	s.mux.HandleFunc("/v1/tenants/{tenant_id}/agents", getOnly(s.listAgents))
	s.mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { writeProblem(w, http.StatusNotFound, "not_found") })
	return s, nil
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := newRequestID()
	h := w.Header()
	h.Set("X-Request-Id", id)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")

	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	s.mux.ServeHTTP(rec, r)

	s.log.LogAttrs(r.Context(), slog.LevelInfo, "request",
		slog.String("route", routeOf(r)),
		slog.Int("status", rec.status),
		slog.String("request_id", id),
	)
}

func routeOf(r *http.Request) string {
	if r.Pattern == "" || r.Pattern == "/" {
		return r.Method + " unmatched"
	}
	return r.Method + " " + r.Pattern
}

func getOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		next(w, r)
	}
}

func (s *server) liveness(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) readiness(w http.ResponseWriter, r *http.Request) {
	var failing []string
	for name, c := range s.deps.Checks {
		if c.Check(r.Context()) != nil {
			failing = append(failing, name)
		}
	}
	if len(failing) == 0 {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
		return
	}
	sort.Strings(failing)
	writeJSON(w, http.StatusServiceUnavailable, struct {
		Status  string   `json:"status"`
		Failing []string `json:"failing"`
	}{"unavailable", failing})
}

func (s *server) openAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(api.OpenAPI)
}

// listAgents evaluates, in this order: authentication, tenant syntax, tenant
// authorization, then kagent. Each step must pass before the next is reached.
func (s *server) listAgents(w http.ResponseWriter, r *http.Request) {
	id, err := s.deps.Authenticator.Authenticate(r)
	if err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			w.Header().Set("WWW-Authenticate", `Session realm="canvas"`)
			writeProblem(w, http.StatusUnauthorized, "unauthenticated")
			return
		}
		writeProblem(w, http.StatusServiceUnavailable, "unavailable")
		return
	}

	tid, err := tenant.Parse(r.PathValue("tenant_id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_tenant")
		return
	}

	// Group authorization and catalog reads hold a shared tenant lock.
	// Bound the combined wait so membership writes can make progress.
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.deps.Authorizer.Authorize(ctx, id, tid); err != nil {
		if errors.Is(err, ErrForbidden) {
			writeProblem(w, http.StatusForbidden, "forbidden")
			return
		}
		writeProblem(w, http.StatusServiceUnavailable, "unavailable")
		return
	}

	agents, err := s.deps.Catalog.ListAgents(ctx, id, tid)
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			writeProblem(w, http.StatusForbidden, "forbidden")
			return
		}
		writeProblem(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	if agents == nil {
		agents = []Agent{}
	}
	writeJSON(w, http.StatusOK, struct {
		TenantID string  `json:"tenant_id"`
		Agents   []Agent `json:"agents"`
	}{tid.String(), agents})
}

func writeProblem(w http.ResponseWriter, status int, code string) {
	body, _ := json.Marshal(Problem{
		Code:      code,
		Title:     problemTitles[code],
		Status:    status,
		RequestID: w.Header().Get("X-Request-Id"),
	})
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		writeProblem(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func newRequestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// Unwrap lets http.ResponseController reach the underlying writer (flushing
// for the streaming routes added by later lots).
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
