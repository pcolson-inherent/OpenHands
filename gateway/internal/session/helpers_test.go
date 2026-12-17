package session_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
	"github.com/pcolson-inherent/openhands/gateway/internal/session"
)

const (
	testOrigin = "https://canvas.example"
	cookieName = "__Host-gateway-session"

	secretAccess  = "access-token-secret-AAAA"
	secretRefresh = "refresh-token-secret-BBBB"
	secretID      = "header.id-token-secret-CCCC.sig"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// spyStore records what the manager hands to the store and can be made to fail.
type spyStore struct {
	session.Store
	mu      sync.Mutex
	created []session.Record
	failing atomic.Bool
}

var errStoreDown = errors.New("store down")

func (s *spyStore) Create(ctx context.Context, r session.Record) error {
	s.mu.Lock()
	s.created = append(s.created, r)
	s.mu.Unlock()
	return s.Store.Create(ctx, r)
}
func (s *spyStore) GetByKey(ctx context.Context, k string) (session.Record, error) {
	if s.failing.Load() {
		return session.Record{}, errStoreDown
	}
	return s.Store.GetByKey(ctx, k)
}
func (s *spyStore) GetByID(ctx context.Context, id string) (session.Record, error) {
	if s.failing.Load() {
		return session.Record{}, errStoreDown
	}
	return s.Store.GetByID(ctx, id)
}

type env struct {
	t      *testing.T
	m      *session.Manager
	store  *spyStore
	clock  *fakeClock
	h      http.Handler
	logs   *strings.Builder
	opened chan struct{}
	closed chan error // causes reported by the /stream handler
	logout atomic.Value
}

func newEnv(t *testing.T, mutate ...func(*session.Config)) *env {
	t.Helper()
	e := &env{
		t:      t,
		clock:  &fakeClock{t: time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)},
		store:  &spyStore{Store: session.NewMemoryStore(100)},
		logs:   &strings.Builder{},
		opened: make(chan struct{}, 8),
		closed: make(chan error, 8),
	}
	cfg := session.Config{
		Store:          e.store,
		TokenKey:       []byte("0123456789abcdef0123456789abcdef"),
		AllowedOrigins: []string{testOrigin},
		IdleTTL:        30 * time.Minute,
		AbsoluteTTL:    8 * time.Hour,
		RotateAfter:    15 * time.Minute,
		RotationGrace:  10 * time.Second,
		TouchInterval:  time.Minute,
		Now:            e.clock.Now,
		Logger:         slog.New(slog.NewTextHandler(e.logs, nil)),
	}
	for _, f := range mutate {
		f(&cfg)
	}
	m, err := session.New(cfg)
	if err != nil {
		t.Fatalf("session.New: %v", err)
	}
	e.m = m

	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) {
		err := m.CreateSession(r.Context(), w, r, testLogin(r.URL.Query().Get("sub")))
		if err != nil {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.Handle("GET /auth/session", m.SessionHandler())
	mux.Handle("POST /auth/logout", m.LogoutHandler())
	whoami := func(w http.ResponseWriter, r *http.Request) {
		id, err := m.Authenticate(r)
		switch {
		case errors.Is(err, httpapi.ErrUnauthenticated):
			w.WriteHeader(http.StatusUnauthorized)
		case err != nil:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			_, _ = io.WriteString(w, id.Issuer+"|"+id.Subject)
		}
	}
	mux.HandleFunc("GET /api/whoami", whoami)
	mux.HandleFunc("POST /api/mutate", whoami)
	mux.Handle("GET /stream", m.Stream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		e.opened <- struct{}{}
		<-r.Context().Done()
		e.closed <- context.Cause(r.Context())
	})))
	e.h = m.Middleware(mux)
	return e
}

func testLogin(sub string) oidc.Login {
	if sub == "" {
		sub = "alice"
	}
	return oidc.Login{
		Identity: oidc.Identity{
			Issuer: "https://sso.example/realms/r", Subject: sub, Email: sub + "@example.org",
			Groups: []string{"g"}, SessionID: "kc-sid",
			Claims: map[string]any{"secret-claim": "x"},
		},
		Tokens:   oidc.TokenSet{AccessToken: secretAccess, RefreshToken: secretRefresh, IDToken: secretID},
		ReturnTo: "/",
	}
}

type reqOpt func(*http.Request)

func cookie(c *http.Cookie) reqOpt { return func(r *http.Request) { r.AddCookie(c) } }
func origin(o string) reqOpt       { return func(r *http.Request) { r.Header.Set("Origin", o) } }
func csrf(tok string) reqOpt       { return func(r *http.Request) { r.Header.Set("X-CSRF-Token", tok) } }
func header(k, v string) reqOpt    { return func(r *http.Request) { r.Header.Set(k, v) } }
func addHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Add(k, v) } }

func (e *env) do(method, target string, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, "https://gateway.example"+target, nil)
	for _, o := range opts {
		o(req)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

// login performs a callback and returns the session cookie it issued.
func (e *env) login(sub string, opts ...reqOpt) *http.Cookie {
	e.t.Helper()
	rec := e.do("GET", "/auth/callback?sub="+sub, opts...)
	if rec.Code != http.StatusFound {
		e.t.Fatalf("login status = %d", rec.Code)
	}
	return sessionCookie(e.t, rec)
}

func sessionCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			return c
		}
	}
	t.Fatalf("no %s cookie in %v", cookieName, rec.Result().Header["Set-Cookie"])
	return nil
}

func maybeSessionCookie(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			return c
		}
	}
	return nil
}

// csrfToken fetches the CSRF token the SPA would read from /auth/session.
func (e *env) csrfToken(c *http.Cookie) string {
	e.t.Helper()
	rec := e.do("GET", "/auth/session", cookie(c))
	if rec.Code != http.StatusOK {
		e.t.Fatalf("/auth/session status = %d", rec.Code)
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.CSRFToken == "" {
		e.t.Fatalf("bad session body %q: %v", rec.Body.String(), err)
	}
	return body.CSRFToken
}

func (e *env) whoami(c *http.Cookie) *httptest.ResponseRecorder {
	if c == nil {
		return e.do("GET", "/api/whoami")
	}
	return e.do("GET", "/api/whoami", cookie(c))
}

func (e *env) mutate(c *http.Cookie, tok, org string) *httptest.ResponseRecorder {
	opts := []reqOpt{cookie(c)}
	if tok != "" {
		opts = append(opts, csrf(tok))
	}
	if org != "" {
		opts = append(opts, origin(org))
	}
	return e.do("POST", "/api/mutate", opts...)
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}
