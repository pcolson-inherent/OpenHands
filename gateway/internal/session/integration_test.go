package session_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
	"github.com/pcolson-inherent/openhands/gateway/internal/session"
)

// miniProvider is the smallest OpenID Provider the real oidc.Authenticator
// accepts: discovery, JWKS, an authorize endpoint that logs the user in at
// once, and a token endpoint.
func miniProvider(t *testing.T) *httptest.Server {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu     sync.Mutex
		nonces = map[string]string{}
		srv    *httptest.Server
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": srv.URL, "authorization_endpoint": srv.URL + "/auth", "token_endpoint": srv.URL + "/token",
			"jwks_uri": srv.URL + "/certs", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/certs", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		mu.Lock()
		nonces["code-"+q.Get("state")] = q.Get("nonce")
		mu.Unlock()
		u, _ := url.Parse(q.Get("redirect_uri"))
		v := u.Query()
		v.Set("code", "code-"+q.Get("state"))
		v.Set("state", q.Get("state"))
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		nonce := nonces[r.PostForm.Get("code")]
		mu.Unlock()
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k"))
		raw, err := jwt.Signed(signer).Claims(map[string]any{
			"iss": srv.URL, "sub": "user-1", "aud": "openhands-gateway", "nonce": nonce, "email": "alice@example.org",
			"sid": "kc-sid", "iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		}).Serialize()
		if err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": secretAccess, "refresh_token": secretRefresh, "token_type": "Bearer", "expires_in": 300, "id_token": raw,
		})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestRealOIDCLoginFeedsTheSessionLayerEndToEnd wires the real oidc package,
// the session Manager and the httpapi.Authenticator seam over TLS and drives
// them like a browser: login, authenticated read, CSRF protected logout,
// refused cookie and closed stream afterwards.
func TestRealOIDCLoginFeedsTheSessionLayerEndToEnd(t *testing.T) {
	provider := miniProvider(t)

	var handler http.Handler
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(gateway.Close)

	m, err := session.New(session.Config{
		Store: session.NewMemoryStore(10), TokenKey: []byte("0123456789abcdef0123456789abcdef"),
		AllowedOrigins: []string{gateway.URL}, SweepInterval: time.Hour,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	auth, err := oidc.New(oidc.Config{
		Issuer: provider.URL, ClientID: "openhands-gateway", RedirectURL: gateway.URL + "/auth/callback",
		Sessions: m, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	streamClosed := make(chan error, 1)
	mux := http.NewServeMux()
	api, err := httpapi.New(httpapi.Deps{
		Authenticator: m, Authorizer: httpapi.Unwired{}, Catalog: httpapi.Unwired{},
		Checks: map[string]httpapi.Checker{"kagent": httpapi.Unwired{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/", api)
	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) {
		id, err := m.Authenticate(r)
		if err != nil {
			status := http.StatusServiceUnavailable
			if errors.Is(err, httpapi.ErrUnauthenticated) {
				status = http.StatusUnauthorized
			}
			w.WriteHeader(status)
			return
		}
		_, _ = io.WriteString(w, id.Issuer+"|"+id.Subject)
	})
	mux.Handle("GET /stream", m.Stream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		streamClosed <- context.Cause(r.Context())
	})))
	handler = m.Handler(auth, mux)

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	do := func(method, path string, hdr map[string]string) *http.Response {
		req, _ := http.NewRequest(method, gateway.URL+path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	body := func(resp *http.Response) string {
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	const agents = "/v1/tenants/29af4287-8abc-42ae-9212-3ee07a1b026b/agents"
	checkAgents := func(want int) {
		t.Helper()
		resp := do("GET", agents, map[string]string{"X-User": "user-1"})
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("agents status = %d, want %d", resp.StatusCode, want)
		}
	}
	checkAgents(http.StatusUnauthorized)

	resp := do("GET", "/auth/login?return_to=/app", nil) // follows login, provider, callback
	if resp.Request.URL.Path != "/app" {
		t.Fatalf("login ended at %s (status %d)", resp.Request.URL, resp.StatusCode)
	}
	resp.Body.Close()

	gwURL, _ := url.Parse(gateway.URL)
	var sess *http.Cookie
	for _, c := range jar.Cookies(gwURL) {
		if c.Name == cookieName {
			sess = c
		}
		for _, secret := range []string{secretAccess, secretRefresh, "eyJ"} {
			if strings.Contains(c.Value, secret) {
				t.Errorf("cookie %s carries a token", c.Name)
			}
		}
	}
	if sess == nil {
		t.Fatal("no session cookie after login")
	}
	if got := body(do("GET", "/api/me", nil)); got != provider.URL+"|user-1" {
		t.Fatalf("/api/me = %q", got)
	}

	// A valid session reaches the unavailable tenant authorizer.
	checkAgents(http.StatusServiceUnavailable)

	var info struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal([]byte(body(do("GET", "/auth/session", nil))), &info); err != nil || info.CSRFToken == "" {
		t.Fatalf("session info: %v", err)
	}
	stream := do("GET", "/stream", map[string]string{"Origin": gateway.URL})
	if stream.StatusCode != 200 {
		t.Fatalf("stream = %d", stream.StatusCode)
	}
	defer stream.Body.Close()

	if resp := do("POST", "/auth/logout", map[string]string{"Origin": "https://evil.example", session.CSRFHeader: info.CSRFToken}); resp.StatusCode != 403 {
		t.Fatalf("cross-origin logout = %d", resp.StatusCode)
	}
	if resp := do("POST", "/auth/logout", map[string]string{"Origin": gateway.URL, session.CSRFHeader: info.CSRFToken}); resp.StatusCode != 204 {
		t.Fatalf("logout = %d", resp.StatusCode)
	}

	select {
	case cause := <-streamClosed:
		if !errors.Is(cause, session.ErrRevoked) {
			t.Fatalf("stream closed with %v", cause)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stream still open after logout")
	}
	// A browser (or attacker) replaying the pre-logout cookie is refused.
	req, _ := http.NewRequest("GET", gateway.URL+agents, nil)
	req.AddCookie(sess)
	plain := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	rr, err := plain.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Body.Close()
	if rr.StatusCode != 401 {
		t.Fatalf("replayed cookie after logout = %d", rr.StatusCode)
	}
}
