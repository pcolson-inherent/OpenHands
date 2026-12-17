package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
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
)

// ---- harness ---------------------------------------------------------------

type recordingSessions struct {
	mu     sync.Mutex
	logins []Login
	err    error
}

func (s *recordingSessions) CreateSession(_ context.Context, w http.ResponseWriter, _ *http.Request, l Login) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.logins = append(s.logins, l)
	// Stand-in for #6: an opaque session id is the only thing the browser gets.
	http.SetCookie(w, &http.Cookie{Name: "gw_session", Value: "opaque-session-id", Path: "/", HttpOnly: true})
	return nil
}

func (s *recordingSessions) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.logins)
}

func (s *recordingSessions) last() Login {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins[len(s.logins)-1]
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	t        *testing.T
	idp      *fakeProvider
	gateway  *httptest.Server
	sessions *recordingSessions
	clock    *clock
	auth     *Authenticator
}

func (e *env) loginURL(returnTo string) string {
	u := e.gateway.URL + "/auth/login"
	if returnTo != "" {
		u += "?return_to=" + url.QueryEscape(returnTo)
	}
	return u
}

func newEnv(t *testing.T, mutate ...func(*Config)) *env {
	t.Helper()
	e := &env{t: t, idp: newFakeProvider(t), sessions: &recordingSessions{}, clock: &clock{t: time.Now()}}

	var handler http.Handler
	e.gateway = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(e.gateway.Close)

	cfg := Config{
		Issuer:               e.idp.issuer(),
		ClientID:             testClientID,
		ClientSecret:         "client-secret",
		RedirectURL:          e.gateway.URL + "/auth/callback",
		Sessions:             e.sessions,
		AllowInsecureCookies: true,
		Now:                  e.clock.Now,
	}
	for _, m := range mutate {
		m(&cfg)
	}
	auth, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.auth = auth
	mux := http.NewServeMux()
	mux.Handle("/auth/login", auth.LoginHandler())
	mux.Handle("/auth/callback", auth.CallbackHandler())
	handler = mux
	return e
}

// browser is an HTTP client with a cookie jar that never follows redirects on
// its own, so tests can look at every hop like a real user agent would.
type browser struct {
	t      *testing.T
	client *http.Client
}

func newBrowser(t *testing.T) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: t, client: &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (b *browser) get(rawURL string) *http.Response {
	b.t.Helper()
	resp, err := b.client.Get(rawURL)
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func body(t *testing.T, r *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// startLogin performs /login and the provider's authorize hop, and returns the
// callback URL the provider sent the browser back to.
func (b *browser) startLogin(e *env, returnTo string) string {
	b.t.Helper()
	r1 := b.get(e.loginURL(returnTo))
	if r1.StatusCode != http.StatusFound {
		b.t.Fatalf("login status = %d, body %q", r1.StatusCode, body(b.t, r1))
	}
	r2 := b.get(r1.Header.Get("Location"))
	if r2.StatusCode != http.StatusFound {
		b.t.Fatalf("authorize status = %d", r2.StatusCode)
	}
	return r2.Header.Get("Location")
}

func assertRejected(t *testing.T, e *env, resp *http.Response, wantStatus int) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Fatalf("status = %d, want %d", resp.StatusCode, wantStatus)
	}
	if n := e.sessions.count(); n != 0 {
		t.Fatalf("%d session(s) created, want 0", n)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "gw_session" {
			t.Fatalf("session cookie set on a rejected callback")
		}
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		t.Fatalf("rejected callback redirected to %q", loc)
	}
}

// ---- happy path ------------------------------------------------------------

func TestLoginRedirectsWithPKCEStateAndNonce(t *testing.T) {
	e := newEnv(t)
	resp := newBrowser(t).get(e.loginURL(""))

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(loc.String(), e.idp.issuer()+"/protocol/openid-connect/auth") {
		t.Fatalf("redirected to %s", loc)
	}
	q := loc.Query()
	want := map[string]string{
		"response_type":         "code",
		"client_id":             testClientID,
		"redirect_uri":          e.gateway.URL + "/auth/callback",
		"code_challenge_method": "S256",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	for _, k := range []string{"state", "nonce", "code_challenge"} {
		if len(q.Get(k)) < 32 {
			t.Errorf("%s = %q, want a high-entropy value", k, q.Get(k))
		}
	}
	if q.Get("state") == q.Get("nonce") {
		t.Error("state and nonce must be independent")
	}
	if !strings.Contains(" "+q.Get("scope")+" ", " openid ") {
		t.Errorf("scope %q lacks openid", q.Get("scope"))
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("Cache-Control = %q", cc)
	}
}

func TestLoginTransactionCookieIsHardened(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.AllowInsecureCookies = false })
	resp := newBrowser(t).get(e.loginURL(""))

	var tx *http.Cookie
	for _, c := range resp.Cookies() {
		tx = c
	}
	if tx == nil {
		t.Fatal("no transaction cookie")
	}
	if !tx.Secure || !tx.HttpOnly || tx.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie flags secure=%v httpOnly=%v sameSite=%v", tx.Secure, tx.HttpOnly, tx.SameSite)
	}
	if tx.Path != "/auth/callback" || tx.MaxAge <= 0 {
		t.Errorf("cookie path=%q maxAge=%d", tx.Path, tx.MaxAge)
	}
	if !strings.HasPrefix(tx.Name, "__Secure-") {
		t.Errorf("cookie name %q lacks __Secure- prefix", tx.Name)
	}
}

func TestCallbackCompletesFlowAndHandsTokensToSessionsOnly(t *testing.T) {
	e := newEnv(t)
	b := newBrowser(t)
	cb := b.startLogin(e, "/conversations/42?tab=chat")

	resp := b.get(cb)

	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/conversations/42?tab=chat" {
		t.Fatalf("status = %d, location = %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if e.sessions.count() != 1 {
		t.Fatalf("sessions = %d", e.sessions.count())
	}
	l := e.sessions.last()
	if l.Identity.Issuer != e.idp.issuer() || l.Identity.Subject != "user-1234" {
		t.Errorf("identity = %+v", l.Identity)
	}
	if l.Identity.Email != "alice@example.org" || !l.Identity.EmailVerified || l.Identity.PreferredUsername != "alice" {
		t.Errorf("identity = %+v", l.Identity)
	}
	if len(l.Identity.Groups) != 1 || l.Identity.Groups[0] != "/tenant-a" || len(l.Identity.RealmRoles) != 1 || l.Identity.RealmRoles[0] != "developer" {
		t.Errorf("groups/roles = %v / %v", l.Identity.Groups, l.Identity.RealmRoles)
	}
	if l.Identity.ExpiresAt.IsZero() {
		t.Error("identity expiry missing")
	}
	if l.Tokens.AccessToken != e.idp.accessToken || l.Tokens.RefreshToken != "refresh-token-secret-value" || l.Tokens.IDToken == "" {
		t.Errorf("tokens were not forwarded to the session creator: %+v", l.Tokens)
	}
	if l.ReturnTo != "/conversations/42?tab=chat" {
		t.Errorf("ReturnTo = %q", l.ReturnTo)
	}

	// Tokens must never reach the browser: not in headers, cookies or body.
	secrets := []string{l.Tokens.AccessToken, l.Tokens.RefreshToken, l.Tokens.IDToken}
	dump := body(t, resp)
	for k, vs := range resp.Header {
		dump += k + ": " + strings.Join(vs, ",") + "\n"
	}
	for _, s := range secrets {
		if strings.Contains(dump, s) {
			t.Errorf("token leaked to the browser: %.12s…", s)
		}
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("missing no-store / no-referrer headers: %v", resp.Header)
	}

	// The transaction cookie is cleared once consumed.
	var cleared bool
	for _, c := range resp.Cookies() {
		if strings.Contains(c.Name, "oidc") && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("transaction cookie not cleared")
	}
}

func TestReturnToIsLimitedToLocalPaths(t *testing.T) {
	for _, evil := range []string{"https://evil.example/x", "//evil.example/x", "/\\evil.example", "javascript:alert(1)", "relative/path", "/ok\nSet-Cookie: x=y"} {
		t.Run(evil, func(t *testing.T) {
			e := newEnv(t)
			b := newBrowser(t)
			resp := b.get(b.startLogin(e, evil))
			if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/" {
				t.Fatalf("status %d location %q, want redirect to /", resp.StatusCode, resp.Header.Get("Location"))
			}
		})
	}
}

func TestConcurrentLoginsInTwoTabsBothComplete(t *testing.T) {
	e := newEnv(t)
	b := newBrowser(t)
	cb1 := b.startLogin(e, "/one")
	cb2 := b.startLogin(e, "/two")

	if r := b.get(cb1); r.Header.Get("Location") != "/one" {
		t.Fatalf("first tab: status %d location %q", r.StatusCode, r.Header.Get("Location"))
	}
	if r := b.get(cb2); r.Header.Get("Location") != "/two" {
		t.Fatalf("second tab: status %d location %q", r.StatusCode, r.Header.Get("Location"))
	}
}

// ---- replay, state and browser binding -------------------------------------

func TestReplayedCallbackCreatesNoSecondSession(t *testing.T) {
	e := newEnv(t)
	b := newBrowser(t)
	cb := b.startLogin(e, "")
	if r := b.get(cb); r.StatusCode != http.StatusFound {
		t.Fatalf("first callback status = %d", r.StatusCode)
	}

	replay := b.get(cb)

	if replay.StatusCode != http.StatusBadRequest || replay.Header.Get("Location") != "" {
		t.Fatalf("replay: status %d, location %q", replay.StatusCode, replay.Header.Get("Location"))
	}
	if n := e.sessions.count(); n != 1 {
		t.Fatalf("sessions = %d, want exactly the first one", n)
	}
	if n := e.idp.tokenEndpointCalls(); n != 1 {
		t.Fatalf("token endpoint calls = %d, replay must not reach the provider", n)
	}
}

func TestCallbackReplayedFromAnotherBrowserIsRejected(t *testing.T) {
	// The attacker captured the callback URL (history, proxy log, referer)
	// but does not hold the victim's binding cookie.
	e := newEnv(t)
	victim := newBrowser(t)
	cb := victim.startLogin(e, "")

	assertRejected(t, e, newBrowser(t).get(cb), http.StatusBadRequest)
	if e.idp.tokenEndpointCalls() != 0 {
		t.Error("code was exchanged for a browser that did not start the login")
	}
	// Without the cookie nothing was consumed: the real user can still finish.
	if r := victim.get(cb); r.StatusCode != http.StatusFound || e.sessions.count() != 1 {
		t.Fatalf("victim: status %d, sessions %d", r.StatusCode, e.sessions.count())
	}
}

func TestCallbackWithForgedBindingCookieIsRejectedAndBurnsTheState(t *testing.T) {
	e := newEnv(t)
	victim := newBrowser(t)
	cb := victim.startLogin(e, "")
	cbURL, _ := url.Parse(cb)
	attacker := newBrowser(t)
	for _, c := range victim.client.Jar.Cookies(cbURL) {
		attacker.client.Jar.SetCookies(cbURL, []*http.Cookie{{Name: c.Name, Value: "forged-" + c.Value, Path: "/"}})
	}

	assertRejected(t, e, attacker.get(cb), http.StatusBadRequest)
	if e.idp.tokenEndpointCalls() != 0 {
		t.Error("code was exchanged despite a forged binding")
	}
	// Fail closed: the state is single use even when presented wrongly.
	assertRejected(t, e, victim.get(cb), http.StatusBadRequest)
}

func TestCallbackWithoutOrWithForeignStateIsRejected(t *testing.T) {
	e := newEnv(t)
	b := newBrowser(t)
	cb, _ := url.Parse(b.startLogin(e, ""))

	cases := map[string]func(url.Values){
		"missing state": func(q url.Values) { q.Del("state") },
		"unknown state": func(q url.Values) { q.Set("state", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") },
		"garbage state": func(q url.Values) { q.Set("state", "../../etc/passwd; x") },
		"missing code":  func(q url.Values) { q.Del("code") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			u := *cb
			q := u.Query()
			mutate(q)
			u.RawQuery = q.Encode()
			assertRejected(t, e, b.get(u.String()), http.StatusBadRequest)
		})
	}
	// None of the above consumed the legitimate transaction.
	if r := b.get(cb.String()); r.StatusCode != http.StatusFound || e.sessions.count() != 1 {
		t.Fatalf("legit callback after junk attempts: status %d, sessions %d", r.StatusCode, e.sessions.count())
	}
}

func TestExpiredTransactionIsRejectedBeforeAnyExchange(t *testing.T) {
	e := newEnv(t)
	b := newBrowser(t)
	cb := b.startLogin(e, "")

	e.clock.Advance(11 * time.Minute)

	assertRejected(t, e, b.get(cb), http.StatusBadRequest)
	if e.idp.tokenEndpointCalls() != 0 {
		t.Error("token endpoint called for an expired transaction")
	}
}

// lenientStore never expires anything: the Authenticator must enforce the TTL
// itself and not trust every TransactionStore to do it.
type lenientStore struct {
	mu sync.Mutex
	m  map[string]Transaction
}

func (s *lenientStore) Save(_ context.Context, k string, tx Transaction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = tx
	return nil
}

func (s *lenientStore) Take(_ context.Context, k string) (Transaction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, ok := s.m[k]
	if !ok {
		return Transaction{}, ErrTransactionNotFound
	}
	delete(s.m, k)
	return tx, nil
}

func TestAuthenticatorEnforcesTTLEvenWithAStoreThatDoesNot(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.Store = &lenientStore{m: map[string]Transaction{}} })
	b := newBrowser(t)
	cb := b.startLogin(e, "")

	e.clock.Advance(11 * time.Minute)

	assertRejected(t, e, b.get(cb), http.StatusBadRequest)
	if e.idp.tokenEndpointCalls() != 0 {
		t.Error("token endpoint called for an expired transaction")
	}
}

func TestCallbackFromAnotherIssuerIsRejected(t *testing.T) {
	// RFC 9207 mix-up defence: the "iss" returned with the code must be ours.
	e := newEnv(t)
	b := newBrowser(t)
	cb, _ := url.Parse(b.startLogin(e, ""))
	q := cb.Query()
	q.Set("iss", "https://evil.example/realms/x")
	cb.RawQuery = q.Encode()

	assertRejected(t, e, b.get(cb.String()), http.StatusUnauthorized)
	if e.idp.tokenEndpointCalls() != 0 {
		t.Error("code sent to the token endpoint despite an issuer mismatch")
	}
}

func TestProviderErrorResponseCreatesNoSessionAndBurnsState(t *testing.T) {
	e := newEnv(t)
	b := newBrowser(t)
	cb, _ := url.Parse(b.startLogin(e, ""))
	q := cb.Query()
	denied := url.Values{"error": {"access_denied"}, "error_description": {"nope"}, "state": {q.Get("state")}}

	assertRejected(t, e, b.get(e.gateway.URL+"/auth/callback?"+denied.Encode()), http.StatusUnauthorized)
	assertRejected(t, e, b.get(cb.String()), http.StatusBadRequest) // state already burned
	if e.idp.tokenEndpointCalls() != 0 {
		t.Error("token endpoint called after an error response")
	}
}

// ---- token validation ------------------------------------------------------

func TestInvalidIDTokensCreateNoSession(t *testing.T) {
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(req mintRequest, c map[string]any) (*rsa.PrivateKey, string){
		"wrong issuer": func(_ mintRequest, c map[string]any) (*rsa.PrivateKey, string) {
			c["iss"] = "https://evil.example/realms/x"
			return nil, ""
		},
		"wrong audience": func(_ mintRequest, c map[string]any) (*rsa.PrivateKey, string) {
			c["aud"] = "another-client"
			delete(c, "azp")
			return nil, ""
		},
		"audience list missing our client": func(_ mintRequest, c map[string]any) (*rsa.PrivateKey, string) {
			c["aud"] = []string{"a", "b"}
			return nil, ""
		},
		"untrusted extra audience with correct azp": func(_ mintRequest, c map[string]any) (*rsa.PrivateKey, string) {
			c["aud"] = []string{testClientID, "other"}
			c["azp"] = testClientID
			return nil, ""
		},
		"foreign azp": func(_ mintRequest, c map[string]any) (*rsa.PrivateKey, string) {
			c["azp"] = "other"
			return nil, ""
		},
		"multiple audiences without azp": func(_ mintRequest, c map[string]any) (*rsa.PrivateKey, string) {
			c["aud"] = []string{testClientID, "other"}
			delete(c, "azp")
			return nil, ""
		},
		"signed with another key": func(_ mintRequest, _ map[string]any) (*rsa.PrivateKey, string) {
			return otherKey, "RS256"
		},
		"expired": func(_ mintRequest, c map[string]any) (*rsa.PrivateKey, string) {
			c["exp"] = time.Now().Add(-time.Hour).Unix()
			return nil, ""
		},
		"nonce mismatch": func(_ mintRequest, c map[string]any) (*rsa.PrivateKey, string) {
			c["nonce"] = "nonce-of-another-login"
			return nil, ""
		},
		"nonce missing": func(_ mintRequest, c map[string]any) (*rsa.PrivateKey, string) {
			delete(c, "nonce")
			return nil, ""
		},
		"missing subject": func(_ mintRequest, c map[string]any) (*rsa.PrivateKey, string) {
			delete(c, "sub")
			return nil, ""
		},
		"wrong at_hash": func(_ mintRequest, c map[string]any) (*rsa.PrivateKey, string) {
			c["at_hash"] = atHash("some-other-access-token")
			return nil, ""
		},
		"unsupported algorithm": func(_ mintRequest, _ map[string]any) (*rsa.PrivateKey, string) {
			return nil, "PS256" // right key, but only RS256 is allowed by default
		},
		"no id_token in token response": func(_ mintRequest, c map[string]any) (*rsa.PrivateKey, string) {
			c["__omit_id_token"] = true
			return nil, ""
		},
	}
	for name, mint := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.idp.setMint(mint)
			b := newBrowser(t)

			assertRejected(t, e, b.get(b.startLogin(e, "")), http.StatusUnauthorized)
		})
	}
}

func TestMatchingAtHashAndAzpAreAccepted(t *testing.T) {
	e := newEnv(t)
	e.idp.setMint(func(req mintRequest, c map[string]any) (*rsa.PrivateKey, string) {
		c["at_hash"] = atHash(req.AccessToken)
		c["azp"] = testClientID
		return nil, ""
	})
	b := newBrowser(t)

	if r := b.get(b.startLogin(e, "")); r.StatusCode != http.StatusFound || e.sessions.count() != 1 {
		t.Fatalf("status %d, sessions %d", r.StatusCode, e.sessions.count())
	}
}

func TestExchangeWithWrongPKCEVerifierFails(t *testing.T) {
	// A provider-side guarantee we rely on: if the verifier the gateway sends
	// does not match the challenge, no token is issued and no session exists.
	e := newEnv(t)
	b := newBrowser(t)
	cb, _ := url.Parse(b.startLogin(e, ""))
	e.idp.mu.Lock()
	for _, c := range e.idp.codes {
		c.challenge = "tampered-challenge"
	}
	e.idp.mu.Unlock()

	assertRejected(t, e, b.get(cb.String()), http.StatusUnauthorized)
}

// ---- policy, sessions, availability ----------------------------------------

func TestPolicyDenialCreatesNoSession(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.Policy = func(_ context.Context, id Identity) error {
			for _, g := range id.Groups {
				if g == "/tenant-b" {
					return nil
				}
			}
			return errors.New("not in the authorized tenant")
		}
	})
	b := newBrowser(t)

	resp := b.get(b.startLogin(e, ""))

	assertRejected(t, e, resp, http.StatusForbidden)
	if strings.Contains(body(t, resp), "tenant") {
		t.Error("policy reason leaked to the browser")
	}
}

func TestSessionCreatorFailureDoesNotRedirectAsLoggedIn(t *testing.T) {
	var logs strings.Builder
	e := newEnv(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	e.sessions.err = errors.New("sensitive-session-detail")
	b := newBrowser(t)

	assertRejected(t, e, b.get(b.startLogin(e, "")), http.StatusInternalServerError)
	if strings.Contains(logs.String(), e.sessions.err.Error()) {
		t.Error("session error leaked to logs")
	}
}

func TestProviderUnavailableAtLoginIsServiceUnavailable(t *testing.T) {
	e := newEnv(t)
	e.idp.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", 500) })
	b := newBrowser(t)

	if r := b.get(e.loginURL("")); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", r.StatusCode)
	}
}

func TestOnlyGETIsAccepted(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/auth/login", "/auth/callback"} {
		resp, err := http.Post(e.gateway.URL+path, "application/x-www-form-urlencoded", strings.NewReader("a=b"))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("POST %s = %d", path, resp.StatusCode)
		}
	}
}

// ---- configuration ---------------------------------------------------------

func TestNewValidatesConfiguration(t *testing.T) {
	good := Config{
		Issuer:      "https://keycloak.example/realms/openhands",
		ClientID:    "gw",
		RedirectURL: "https://gateway.example/auth/callback",
		Sessions:    &recordingSessions{},
	}
	if _, err := New(good); err != nil {
		t.Fatalf("good config rejected: %v", err)
	}
	cases := map[string]func(*Config){
		"insecure production cookie": func(c *Config) { c.AllowInsecureCookies = true },
		"no issuer":                  func(c *Config) { c.Issuer = "" },
		"no client id":               func(c *Config) { c.ClientID = "" },
		"no redirect":                func(c *Config) { c.RedirectURL = "" },
		"no session creator":         func(c *Config) { c.Sessions = nil },
		"http issuer":                func(c *Config) { c.Issuer = "http://keycloak.example/realms/x" },
		"http redirect":              func(c *Config) { c.RedirectURL = "http://gateway.example/auth/callback" },
		"redirect with query":        func(c *Config) { c.RedirectURL = "https://gateway.example/cb?x=1" },
		"symmetric algorithms":       func(c *Config) { c.SigningAlgs = []string{"HS256"} },
		"alg none":                   func(c *Config) { c.SigningAlgs = []string{"none"} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := good
			mutate(&c)
			if _, err := New(c); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
	loopback := good
	loopback.Issuer = "http://127.0.0.1:8080/realms/dev"
	loopback.RedirectURL = "http://localhost:3000/auth/callback"
	if _, err := New(loopback); err != nil {
		t.Fatalf("loopback http should be allowed for development: %v", err)
	}
}

func TestLoginLimitIsPerPeerAndExpires(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.Store = NewMemoryStore(c.Now, 63) })
	login := func(peer string, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, e.loginURL(""), nil)
		r.RemoteAddr = peer
		r.Header.Set("X-Forwarded-For", randomToken())
		w := httptest.NewRecorder()
		e.auth.LoginHandler().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("peer %s received %d, want %d", peer, w.Code, want)
		}
		if want == http.StatusTooManyRequests && len(w.Result().Cookies()) != 0 {
			t.Fatal("limited login set a transaction cookie")
		}
	}
	for range 60 {
		login("192.0.2.1:1234", http.StatusFound)
	}
	for range 4 {
		login("192.0.2.1:5678", http.StatusTooManyRequests)
	}
	login("192.0.2.2:1234", http.StatusFound)
	e.clock.Advance(time.Minute)
	login("192.0.2.1:5678", http.StatusFound)
}

func TestLoginBudgetAcrossPeers(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.LoginStartsPerPeer = 1; c.LoginStartsTotal = 2 })
	for i, tc := range []struct {
		peer string
		want int
	}{
		{"192.0.2.1:123", 302}, {"192.0.2.1:123", 429}, {"192.0.2.2:123", 302}, {"192.0.2.3:123", 429},
	} {
		r := httptest.NewRequest(http.MethodGet, e.loginURL(""), nil)
		r.RemoteAddr = tc.peer
		w := httptest.NewRecorder()
		e.auth.LoginHandler().ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("request %d got %d want %d", i, w.Code, tc.want)
		}
	}
}
