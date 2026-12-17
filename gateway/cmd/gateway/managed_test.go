package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/session"
)

const (
	cookieName = "__Host-gateway-session"
	agentsPath = "/v1/tenants/29af4287-8abc-42ae-9212-3ee07a1b026b/agents"
)

// syncBuffer is a log sink safe for the gateway goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// testGateway is one gateway process (run) behind a TLS front that plays the
// ingress: the gateway itself listens in plain HTTP, browsers only ever see the
// https public origin.
type testGateway struct {
	t       *testing.T
	origin  string
	logs    *syncBuffer
	secrets []string // values that must never appear in logs or errors
	stop    func() error
	trust   *x509.CertPool
	env     map[string]string

	mu         sync.Mutex
	setCookies []*http.Cookie // every cookie a browser received, attributes included
}

// recordingTransport keeps the Set-Cookie attributes a cookie jar discards.
type recordingTransport struct {
	g    *testGateway
	base http.RoundTripper
}

func (rt recordingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := rt.base.RoundTrip(r)
	if err == nil {
		rt.g.mu.Lock()
		rt.g.setCookies = append(rt.g.setCookies, resp.Cookies()...)
		rt.g.mu.Unlock()
	}
	return resp, err
}

// receivedCookie returns the last cookie of that name any browser received.
func (g *testGateway) receivedCookie(name string) *http.Cookie {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i := len(g.setCookies) - 1; i >= 0; i-- {
		if g.setCookies[i].Name == name {
			return g.setCookies[i]
		}
	}
	return nil
}

type gatewayOptions struct {
	canvas    http.Handler
	provider  *fakeProvider
	db        testDatabase
	sessKey   []byte
	configure func(env map[string]string)
	overrides overrides
}

func startGateway(t *testing.T, opts gatewayOptions) *testGateway {
	t.Helper()
	if opts.sessKey == nil {
		opts.sessKey = []byte(randomHex(16)) // 32 bytes
	}
	var target atomic.Value
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if opts.canvas != nil && !strings.HasPrefix(r.URL.Path, "/auth/") && !strings.HasPrefix(r.URL.Path, "/v1/") {
			opts.canvas.ServeHTTP(w, r)
			return
		}
		addr, _ := target.Load().(string)
		(&httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&url.URL{Scheme: "http", Host: addr})
			pr.Out.Host = pr.In.Host
		}}).ServeHTTP(w, r)
	}))
	front.StartTLS()
	t.Cleanup(front.Close)
	pool := x509.NewCertPool()
	pool.AddCert(front.Certificate())

	g := &testGateway{t: t, origin: front.URL, logs: &syncBuffer{}, trust: pool}
	g.env = map[string]string{
		"GATEWAY_KAGENT_URL":             "http://kagent.internal:8083",
		"GATEWAY_LISTEN_ADDR":            "127.0.0.1:0",
		"GATEWAY_AUTH_ENABLED":           "true",
		"GATEWAY_OIDC_ISSUER_URL":        opts.provider.issuer(),
		"GATEWAY_OIDC_CLIENT_ID":         testClientID,
		"GATEWAY_OIDC_CLIENT_SECRET":     testClientSecret,
		"GATEWAY_PUBLIC_ORIGIN":          front.URL,
		"GATEWAY_ACCOUNT_POLICY":         "both",
		"GATEWAY_DATABASE_URL":           opts.db.DSN,
		"GATEWAY_SESSION_KEY":            base64.StdEncoding.EncodeToString(opts.sessKey),
		"GATEWAY_MAX_SESSIONS":           "100",
		"GATEWAY_MAX_LOGIN_TRANSACTIONS": "100",
	}
	if opts.configure != nil {
		opts.configure(g.env)
	}
	g.secrets = []string{testClientSecret, g.env["GATEWAY_DATABASE_URL"], string(opts.sessKey), g.env["GATEWAY_SESSION_KEY"], testAccessToken, testRefreshToken}
	if i := strings.Index(opts.db.DSN, "postgres:"); i >= 0 {
		pw := strings.TrimPrefix(opts.db.DSN[i:], "postgres:")
		g.secrets = append(g.secrets, pw[:strings.Index(pw, "@")])
	}

	ov := opts.overrides
	ov.httpClient = opts.provider.server.Client()

	ctx, cancel := context.WithCancel(context.Background())
	listening := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- runWith(ctx, func(k string) string { return g.env[k] }, g.logs, func(a net.Addr) { listening <- a }, ov)
	}()
	select {
	case a := <-listening:
		target.Store(a.String())
	case err := <-done:
		cancel()
		t.Fatalf("gateway exited early: %v\nlogs: %s", err, g.logs.String())
	case <-time.After(30 * time.Second):
		cancel()
		t.Fatal("gateway did not start")
	}

	var once sync.Once
	var stopErr error
	g.stop = func() error {
		once.Do(func() {
			cancel()
			select {
			case stopErr = <-done:
			case <-time.After(20 * time.Second):
				t.Error("gateway did not stop")
			}
		})
		return stopErr
	}
	t.Cleanup(func() { _ = g.stop() })
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("gateway logs:\n%s", g.logs.String())
		}
	})
	return g
}

// browser is an HTTP client with its own cookie jar that trusts the test CA.
func (g *testGateway) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Transport: recordingTransport{g, &http.Transport{TLSClientConfig: &tls.Config{RootCAs: g.trust}}}}
}

func (g *testGateway) do(c *http.Client, method, path string, header map[string]string) (*http.Response, string) {
	g.t.Helper()
	req, _ := http.NewRequest(method, g.origin+path, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		g.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// login drives the browser through /auth/login, the provider and the callback.
func (g *testGateway) login(c *http.Client) *http.Response {
	g.t.Helper()
	resp, _ := g.do(c, http.MethodGet, "/auth/login?return_to=/app", nil)
	return resp
}

func (g *testGateway) sessionCookie(c *http.Client) *http.Cookie {
	u, _ := url.Parse(g.origin)
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == cookieName {
			return ck
		}
	}
	return nil
}

func (g *testGateway) csrf(c *http.Client) string {
	g.t.Helper()
	resp, body := g.do(c, http.MethodGet, "/auth/session", nil)
	var info struct {
		Issuer    string `json:"issuer"`
		Subject   string `json:"subject"`
		CSRFToken string `json:"csrf_token"`
	}
	if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &info) != nil || info.CSRFToken == "" {
		g.t.Fatalf("/auth/session = %d %s", resp.StatusCode, body)
	}
	return info.CSRFToken
}

func (g *testGateway) assertNoSecretInLogs() {
	g.t.Helper()
	logs := g.logs.String()
	for _, s := range g.secrets {
		if s != "" && strings.Contains(logs, s) {
			g.t.Errorf("logs contain a secret value")
		}
	}
}

func TestManagedBrowserLoginProvisionsTheAccountAndStoresTheSessionDurably(t *testing.T) {
	db, provider := newDatabase(t, true), newFakeProvider(t)
	g := startGateway(t, gatewayOptions{provider: provider, db: db})
	browser := g.browser()

	resp, body := g.do(browser, http.MethodGet, agentsPath, nil)
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != `Session realm="canvas"` {
		t.Fatalf("anonymous request = %d %s", resp.StatusCode, body)
	}

	// Login goes /auth/login -> provider (TLS) -> /auth/callback -> return_to.
	if end := g.login(browser); end.Request.URL.Path != "/app" {
		t.Fatalf("login ended at %s (status %d)", end.Request.URL, end.StatusCode)
	}
	ck := g.sessionCookie(browser)
	if ck == nil {
		t.Fatal("no session cookie after login")
	}
	if set := g.receivedCookie(cookieName); set == nil || !set.Secure || !set.HttpOnly || set.SameSite != http.SameSiteLaxMode || set.Path != "/" || set.Domain != "" {
		t.Fatalf("session cookie attributes = %+v, want Secure, HttpOnly, SameSite=Lax, Path=/ and no Domain", set)
	}
	for _, token := range []string{testAccessToken, testRefreshToken, "eyJ"} {
		if strings.Contains(ck.Value, token) {
			t.Errorf("the cookie carries %q", token)
		}
	}

	resp, body = g.do(browser, http.MethodGet, "/auth/session", nil)
	var info struct{ Issuer, Subject string }
	if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &info) != nil || info.Issuer != provider.issuer() || info.Subject != "user-1" {
		t.Fatalf("/auth/session = %d %s", resp.StatusCode, body)
	}
	if strings.Contains(body, testAccessToken) || strings.Contains(body, testRefreshToken) {
		t.Error("/auth/session exposes a provider token")
	}

	// The account and its personal space exist before the session.
	if n := db.count(t, `SELECT count(*) FROM external_references WHERE issuer = $1 AND subject = 'user-1'`, provider.issuer()); n != 1 {
		t.Errorf("accounts = %d, want 1", n)
	}
	if n := db.count(t, `SELECT count(*) FROM tenants WHERE kind = 'personal'`); n != 1 {
		t.Errorf("personal tenants = %d, want 1 under the both policy", n)
	}
	// The session is in PostgreSQL, sealed and keyed by a digest.
	if n := db.count(t, `SELECT count(*) FROM web_sessions`); n != 1 {
		t.Errorf("web sessions = %d, want 1", n)
	}
	for _, canary := range []string{testAccessToken, testRefreshToken, ck.Value} {
		if n := db.count(t, `SELECT count(*) FROM web_sessions WHERE position($1::bytea in sealed_tokens) > 0`, []byte(canary)); n != 0 {
			t.Errorf("a secret is stored in clear in sealed_tokens")
		}
		if n := db.count(t, `SELECT count(*) FROM web_session_keys WHERE key = $1`, canary); n != 0 {
			t.Errorf("the cookie value is stored instead of its digest")
		}
	}

	// A second login of the same subject reuses the account and the space.
	other := g.browser()
	g.login(other)
	if db.count(t, `SELECT count(*) FROM users`) != 1 || db.count(t, `SELECT count(*) FROM tenants WHERE kind = 'personal'`) != 1 {
		t.Error("a second login created a second account or personal tenant")
	}
	if n := db.count(t, `SELECT count(*) FROM web_sessions`); n != 2 {
		t.Errorf("web sessions = %d, want 2", n)
	}
	g.assertNoSecretInLogs()
}

func TestManagedTenantAuthorizationPrecedesUnavailableKagent(t *testing.T) {
	db, provider := newDatabase(t, true), newFakeProvider(t)
	g := startGateway(t, gatewayOptions{provider: provider, db: db})
	browser := g.browser()
	g.login(browser)

	var personal, group string
	if err := db.DB.QueryRow("SELECT id FROM tenants WHERE kind='personal'").Scan(&personal); err != nil {
		t.Fatal(err)
	}
	if err := db.DB.QueryRow(`WITH team AS (INSERT INTO tenants(kind,name) VALUES ('group','Test') RETURNING id)
 INSERT INTO memberships(tenant_id,user_id,role) SELECT team.id,users.id,'owner' FROM team,users RETURNING tenant_id`).Scan(&group); err != nil {
		t.Fatal(err)
	}
	check := func(path string, want int, code string) {
		t.Helper()
		resp, body := g.do(browser, http.MethodGet, path, nil)
		var problem struct{ Code string }
		if json.Unmarshal([]byte(body), &problem) != nil || resp.StatusCode != want || problem.Code != code {
			t.Fatalf("%s = %d %s, want %d %s", path, resp.StatusCode, body, want, code)
		}
	}
	check(agentsPath, 403, "forbidden")
	check("/v1/tenants/"+personal+"/agents", 503, "unavailable")
	groupPath := "/v1/tenants/" + group + "/agents"
	check(groupPath, 503, "unavailable")
	if _, err := db.DB.Exec("UPDATE tenants SET archived_at=now() WHERE id=$1", group); err != nil {
		t.Fatal(err)
	}
	check(groupPath, 403, "forbidden")
	if resp, _ := g.do(browser, http.MethodGet, "/healthz", nil); resp.StatusCode != 200 {
		t.Errorf("/healthz = %d", resp.StatusCode)
	}
	resp, body := g.do(browser, http.MethodGet, "/readyz", nil)
	var ready struct{ Failing []string }
	if err := json.Unmarshal([]byte(body), &ready); err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/readyz = %d %s, want 503", resp.StatusCode, body)
	}
	if got := strings.Join(ready.Failing, ","); got != "kagent" {
		t.Errorf("failing checks = %q, want kagent", got)
	}
}

func TestManagedLogoutRevokesTheSharedSessionAndRefusesTheReplayedCookie(t *testing.T) {
	db, provider := newDatabase(t, true), newFakeProvider(t)
	g := startGateway(t, gatewayOptions{provider: provider, db: db})
	browser := g.browser()
	g.login(browser)
	token := g.csrf(browser)
	stolen := g.sessionCookie(browser)

	if resp, _ := g.do(browser, http.MethodPost, "/auth/logout", map[string]string{"Origin": g.origin}); resp.StatusCode != 403 {
		t.Errorf("logout without CSRF token = %d, want 403", resp.StatusCode)
	}
	if resp, _ := g.do(browser, http.MethodPost, "/auth/logout", map[string]string{"Origin": "https://evil.example", session.CSRFHeader: token}); resp.StatusCode != 403 {
		t.Errorf("cross-origin logout = %d, want 403", resp.StatusCode)
	}
	if n := db.count(t, `SELECT count(*) FROM web_sessions`); n != 1 {
		t.Fatalf("a refused logout removed the session (%d rows)", n)
	}

	if resp, _ := g.do(browser, http.MethodPost, "/auth/logout", map[string]string{"Origin": g.origin, session.CSRFHeader: token}); resp.StatusCode != 204 {
		t.Fatalf("logout = %d, want 204", resp.StatusCode)
	}
	if n := db.count(t, `SELECT count(*) FROM web_sessions`); n != 0 {
		t.Errorf("web sessions after logout = %d, want 0", n)
	}
	// Another client replaying the pre-logout cookie is refused.
	attacker := g.browser()
	req, _ := http.NewRequest(http.MethodGet, g.origin+"/auth/session", nil)
	req.AddCookie(stolen)
	resp, err := attacker.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("replayed cookie = %d, want 401", resp.StatusCode)
	}
	g.assertNoSecretInLogs()
}

func TestManagedReplicasShareSessionsAndLoginTransactions(t *testing.T) {
	db, provider := newDatabase(t, true), newFakeProvider(t)
	key := []byte(randomHex(16))
	a := startGateway(t, gatewayOptions{provider: provider, db: db, sessKey: key})
	b := startGateway(t, gatewayOptions{provider: provider, db: db, sessKey: key})
	browser := a.browser()
	a.login(browser)
	cookie := a.sessionCookie(browser)

	onB := func() int {
		req, _ := http.NewRequest(http.MethodGet, b.origin+"/auth/session", nil)
		req.AddCookie(cookie)
		resp, err := b.browser().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := onB(); got != 200 {
		t.Fatalf("session created on replica A seen by replica B = %d, want 200", got)
	}
	token := a.csrf(browser)
	if resp, _ := a.do(browser, http.MethodPost, "/auth/logout", map[string]string{"Origin": a.origin, session.CSRFHeader: token}); resp.StatusCode != 204 {
		t.Fatalf("logout on A = %d", resp.StatusCode)
	}
	if got := onB(); got != http.StatusUnauthorized {
		t.Errorf("session revoked on A still accepted by B = %d, want 401", got)
	}
}

func TestManagedGroupsPolicyCreatesNoPersonalTenant(t *testing.T) {
	db, provider := newDatabase(t, true), newFakeProvider(t)
	g := startGateway(t, gatewayOptions{provider: provider, db: db, configure: func(env map[string]string) {
		env["GATEWAY_ACCOUNT_POLICY"] = "groups"
	}})
	g.login(g.browser())
	if db.count(t, `SELECT count(*) FROM users`) != 1 || db.count(t, `SELECT count(*) FROM tenants`) != 0 {
		t.Error("the groups policy must create the account alone")
	}
}

func TestManagedLoginIsRefusedWithoutASessionWhenProvisioningFails(t *testing.T) {
	db, provider := newDatabase(t, true), newFakeProvider(t)
	g := startGateway(t, gatewayOptions{provider: provider, db: db})
	// The schema is valid at start, then provisioning loses its tenant tables.
	if _, err := db.DB.Exec(`DROP TABLE memberships, tenants`); err != nil {
		t.Fatal(err)
	}
	browser := g.browser()
	resp := g.login(browser)
	if resp.StatusCode < 400 {
		t.Errorf("login ended with %d at %s, want a refusal", resp.StatusCode, resp.Request.URL)
	}
	if g.sessionCookie(browser) != nil {
		t.Error("a session cookie was issued for an unprovisioned account")
	}
	if n := db.count(t, `SELECT count(*) FROM web_sessions`); n != 0 {
		t.Errorf("web sessions = %d, want 0: the provisioner must run before the session layer", n)
	}
}

func TestManagedPurgesExpiredRowsAndShutsDownCleanly(t *testing.T) {
	db, provider := newDatabase(t, true), newFakeProvider(t)
	tx, err := db.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO web_sessions (id, issuer, subject, sealed_tokens, created_at, rotated_at, last_seen_at, expires_at)
		   VALUES ('dead', 'iss', 'sub', '\x00', now() - interval '3 hours', now() - interval '3 hours', now() - interval '3 hours', now() - interval '1 hour')`,
		`INSERT INTO web_session_keys (key, session_id, slot) VALUES ('deadkey', 'dead', 0)`,
		`INSERT INTO oidc_login_transactions (key, sealed, expires_at) VALUES ('deadtx', decode(repeat('00', 40), 'hex'), now() - interval '1 hour')`,
	} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	g := startGateway(t, gatewayOptions{provider: provider, db: db, overrides: overrides{
		tuneSession:              func(c *session.Config) { c.PurgeInterval, c.SweepInterval = 50*time.Millisecond, 50*time.Millisecond },
		transactionPurgeInterval: 50 * time.Millisecond,
	}})
	eventually(t, 10*time.Second, "expired rows to be purged", func() bool {
		return db.count(t, `SELECT count(*) FROM web_sessions`) == 0 && db.count(t, `SELECT count(*) FROM oidc_login_transactions`) == 0
	})
	if db.serverConnections(t) == 0 {
		t.Fatal("the gateway holds no database connection while running")
	}

	if err := g.stop(); err != nil {
		t.Fatalf("graceful shutdown returned %v", err)
	}
	eventually(t, 5*time.Second, "the pool to close its connections", func() bool { return db.serverConnections(t) == 0 })
}

func eventually(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestLoginReportsCapacitySeparatelyFromStorageFailure(t *testing.T) {
	db, provider := newDatabase(t, true), newFakeProvider(t)
	g := startGateway(t, gatewayOptions{provider: provider, db: db, configure: func(env map[string]string) {
		env["GATEWAY_MAX_SESSIONS"] = "1"
		env["GATEWAY_MAX_LOGIN_TRANSACTIONS"] = "1"
	}})
	g.login(g.browser())
	check := func(want string) {
		t.Helper()
		browser := g.browser()
		resp, body := g.do(browser, "GET", "/auth/login?return_to=/app", nil)
		if resp.StatusCode != 503 || strings.TrimSpace(body) != want || g.sessionCookie(browser) != nil || !strings.Contains(g.logs.String(), want) {
			t.Errorf("want %q, got status %d, body %q", want, resp.StatusCode, body)
		}
	}
	check("session capacity reached")
	pending := g.browser()
	pending.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if response := g.login(pending); response.StatusCode != http.StatusFound {
		t.Fatalf("pending login: %d", response.StatusCode)
	}
	check("too many pending logins")
	if _, err := db.DB.Exec("DROP TABLE oidc_login_transactions"); err != nil {
		t.Fatal(err)
	}
	check("login storage unavailable")
	g.assertNoSecretInLogs()
}
