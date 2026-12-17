package session_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
	"github.com/pcolson-inherent/openhands/gateway/internal/session"
)

const wantIdentity = "https://sso.example/realms/r|alice"

func TestCreateSessionIssuesAnOpaqueHardenedCookieWithoutAnyToken(t *testing.T) {
	e := newEnv(t)

	rec := e.do("GET", "/auth/callback?sub=alice")
	c := sessionCookie(t, rec)

	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		t.Errorf("cookie attributes: %+v", c)
	}
	if len(c.Value) != 43 {
		t.Errorf("cookie value must be 256 random bits, got %d chars", len(c.Value))
	}
	if c.MaxAge != int((8 * time.Hour).Seconds()) {
		t.Errorf("Max-Age = %d, want the absolute lifetime", c.MaxAge)
	}
	for _, line := range rec.Result().Header.Values("Set-Cookie") {
		for _, secret := range []string{secretAccess, secretRefresh, secretID, "alice"} {
			if strings.Contains(line, secret) {
				t.Errorf("Set-Cookie leaks %q: %s", secret, line)
			}
		}
	}
	if got := e.whoami(c).Body.String(); got != wantIdentity {
		t.Errorf("whoami = %q", got)
	}
}

func TestStoreNeverSeesTheCookieValueNorAnyTokenInClear(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")

	rec := e.store.created[0]
	if rec.Key == c.Value || strings.Contains(rec.Key, c.Value) {
		t.Error("store holds the cookie value instead of a digest")
	}
	for _, secret := range []string{secretAccess, secretRefresh, secretID} {
		if bytes.Contains(rec.SealedTokens, []byte(secret)) {
			t.Errorf("sealed tokens contain %q in clear", secret)
		}
	}
	if rec.Profile.Subject != "alice" || rec.Profile.ProviderSessionID != "kc-sid" {
		t.Errorf("profile = %+v", rec.Profile)
	}
}

func TestTokensStayServerSideAndRoundTrip(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	var got oidc.TokenSet
	var gotErr error
	h := e.m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ok := session.FromContext(r.Context())
		if !ok {
			gotErr = errors.New("no session in context")
			return
		}
		got, gotErr = e.m.Tokens(r.Context(), s.ID)
	}))
	req := httptest.NewRequest("GET", "https://gateway.example/x", nil)
	req.AddCookie(c)
	h.ServeHTTP(httptest.NewRecorder(), req)

	if gotErr != nil || got.AccessToken != secretAccess || got.RefreshToken != secretRefresh || got.IDToken != secretID {
		t.Fatalf("tokens = %+v, err = %v", got, gotErr)
	}
}

func TestSealedTokensAreBoundToTheirSession(t *testing.T) {
	e := newEnv(t)
	e.login("alice")
	e.login("bob")
	alice, bob := e.store.created[0], e.store.created[1]
	ctx := context.Background()

	// A database writer copies bob's sealed blob into alice's row.
	if err := e.store.Store.Revoke(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	alice.SealedTokens = bob.SealedTokens
	if err := e.store.Store.Create(ctx, alice); err != nil {
		t.Fatal(err)
	}

	if _, err := e.m.Tokens(ctx, alice.ID); err == nil {
		t.Fatal("tokens sealed for another session were accepted")
	}
	if _, err := e.m.Tokens(ctx, bob.ID); err != nil {
		t.Fatalf("untouched session: %v", err)
	}
}

func TestAuthenticateRefusesMissingForgedAndHeaderIdentities(t *testing.T) {
	e := newEnv(t)
	e.login("alice")

	cases := map[string]*httptest.ResponseRecorder{
		"no cookie":       e.whoami(nil),
		"forged cookie":   e.whoami(&http.Cookie{Name: cookieName, Value: strings.Repeat("A", 43)}),
		"junk cookie":     e.whoami(&http.Cookie{Name: cookieName, Value: "short"}),
		"identity hdr":    e.do("GET", "/api/whoami", header("X-Forwarded-User", "alice"), header("X-Remote-User", "alice")),
		"wrong cookie nm": e.whoami(&http.Cookie{Name: "gateway-session", Value: strings.Repeat("A", 43)}),
	}
	for name, rec := range cases {
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status = %d", name, rec.Code)
		}
	}
}

func TestAuthenticateWithoutTheMiddlewareFailsClosed(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	req := httptest.NewRequest("GET", "https://gateway.example/x", nil)
	req.AddCookie(c)

	if _, err := e.m.Authenticate(req); !errors.Is(err, httpapi.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable: CSRF and rotation would be skipped", err)
	}
}

func TestAbsoluteExpiryCannotBeExtendedByActivity(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")

	for i := 1; i <= 19; i++ { // constant activity up to 7h55
		e.clock.Advance(25 * time.Minute)
		rec := e.whoami(c)
		if rec.Code != http.StatusOK {
			t.Fatalf("step %d: status %d", i, rec.Code)
		}
		if nc := maybeSessionCookie(rec); nc != nil {
			c = nc
		}
	}
	e.clock.Advance(25 * time.Minute) // 8h20 after login, never idle

	rec := e.whoami(c)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d after the absolute lifetime", rec.Code)
	}
	if cc := maybeSessionCookie(rec); cc == nil || cc.MaxAge >= 0 {
		t.Errorf("expired cookie must be cleared, got %+v", cc)
	}
}

func TestInactivityExpiresTheSessionAndActivityKeepsItAlive(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")

	use := func(minutes int) *httptest.ResponseRecorder {
		e.clock.Advance(time.Duration(minutes) * time.Minute)
		rec := e.whoami(c)
		if nc := maybeSessionCookie(rec); nc != nil && nc.MaxAge > 0 {
			c = nc // follow the rotation like a browser
		}
		return rec
	}
	if rec := use(20); rec.Code != http.StatusOK {
		t.Fatalf("20 min: status %d", rec.Code)
	}
	if rec := use(20); rec.Code != http.StatusOK { // 40 min since login, 20 since last use
		t.Fatalf("activity did not renew the idle timer: %d", rec.Code)
	}
	e.clock.Advance(31 * time.Minute)
	rec := e.whoami(c)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("idle session accepted: %d", rec.Code)
	}
	if cc := maybeSessionCookie(rec); cc == nil || cc.MaxAge >= 0 {
		t.Errorf("idle cookie must be cleared, got %+v", cc)
	}
	// The dead session is gone for good, even if the clock were wrong later.
	if _, err := e.store.GetByID(context.Background(), e.store.created[0].ID); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("expired session still stored: %v", err)
	}
}

func TestIdentifierIsRotatedPeriodicallyWithAGraceForInFlightRequests(t *testing.T) {
	e := newEnv(t)
	old := e.login("alice")

	e.clock.Advance(14 * time.Minute)
	if rec := e.whoami(old); maybeSessionCookie(rec) != nil {
		t.Fatal("rotated too early")
	}

	e.clock.Advance(2 * time.Minute) // 16 min after issue
	rec := e.whoami(old)
	fresh := maybeSessionCookie(rec)
	if rec.Code != http.StatusOK || fresh == nil {
		t.Fatalf("no rotation: status %d, cookie %v", rec.Code, fresh)
	}
	if fresh.Value == old.Value || !fresh.Secure || !fresh.HttpOnly || fresh.SameSite != http.SameSiteLaxMode {
		t.Errorf("rotated cookie: %+v", fresh)
	}
	wantMax := int((8*time.Hour - 16*time.Minute).Seconds())
	if fresh.MaxAge != wantMax {
		t.Errorf("rotation extended the absolute lifetime: Max-Age %d, want %d", fresh.MaxAge, wantMax)
	}

	// A request that left before the new cookie arrived still carries the old one.
	e.clock.Advance(5 * time.Second)
	rec = e.whoami(old)
	if retry := maybeSessionCookie(rec); rec.Code != http.StatusOK || retry == nil || retry.Value != fresh.Value {
		t.Fatalf("in-flight request with the previous cookie: %d / %v", rec.Code, maybeSessionCookie(rec))
	}
	if rec := e.whoami(fresh); rec.Code != http.StatusOK {
		t.Fatalf("new cookie refused: %d", rec.Code)
	}
	e.clock.Advance(5 * time.Second)
	if w := e.whoami(old); w.Code != http.StatusUnauthorized {
		t.Fatal("recovery extended the original grace period")
	}
}

func TestReplayOfARotatedCookieAfterTheGraceRevokesTheWholeSession(t *testing.T) {
	e := newEnv(t)
	old := e.login("alice")
	e.clock.Advance(16 * time.Minute)
	fresh := maybeSessionCookie(e.whoami(old))

	e.clock.Advance(11 * time.Second)
	if rec := e.whoami(old); rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale cookie accepted: %d", rec.Code)
	}
	if rec := e.whoami(fresh); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session survived a replay of a rotated cookie: %d", rec.Code)
	}
}

func TestLoginRevokesTheSessionPresentedByTheBrowser(t *testing.T) {
	e := newEnv(t)
	old := e.login("alice")

	fresh := e.login("bob", cookie(old))

	if fresh.Value == old.Value {
		t.Fatal("session id reused across logins")
	}
	if rec := e.whoami(old); rec.Code != http.StatusUnauthorized {
		t.Fatalf("pre-login session survived (fixation): %d", rec.Code)
	}
	if got := e.whoami(fresh).Body.String(); got != "https://sso.example/realms/r|bob" {
		t.Fatalf("whoami = %q", got)
	}
}

func TestLogoutRevokesTheSessionClearsTheCookieAndRefusesReplay(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	tok := e.csrfToken(c)

	rec := e.do("POST", "/auth/logout", cookie(c), origin(testOrigin), csrf(tok))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout status = %d", rec.Code)
	}
	cleared := sessionCookie(t, rec)
	if cleared.MaxAge >= 0 || cleared.Value != "" || !cleared.Secure || !cleared.HttpOnly || cleared.Path != "/" {
		t.Errorf("cleared cookie: %+v", cleared)
	}
	if rec := e.whoami(c); rec.Code != http.StatusUnauthorized {
		t.Fatalf("cookie accepted after logout: %d", rec.Code)
	}
	if rec := e.mutate(c, tok, testOrigin); rec.Code != http.StatusUnauthorized {
		t.Fatalf("mutation accepted after logout: %d", rec.Code)
	}
}

func TestLogoutWithoutSessionIsIdempotent(t *testing.T) {
	e := newEnv(t)
	rec := e.do("POST", "/auth/logout", origin(testOrigin))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestLogoutNeedsCSRFAndOriginSoAForeignSiteCannotLogTheUserOut(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")

	if rec := e.do("POST", "/auth/logout", cookie(c), origin("https://evil.example")); rec.Code != http.StatusForbidden {
		t.Fatalf("forged logout: %d", rec.Code)
	}
	if rec := e.do("POST", "/auth/logout", cookie(c), origin(testOrigin)); rec.Code != http.StatusForbidden {
		t.Fatalf("logout without CSRF token: %d", rec.Code)
	}
	if rec := e.whoami(c); rec.Code != http.StatusOK {
		t.Fatalf("session was destroyed by a refused logout: %d", rec.Code)
	}
}

func TestLogoutCallsTheProviderHookAndStillSucceedsWhenItFails(t *testing.T) {
	var gotTokens oidc.TokenSet
	hookErr := error(nil)
	e := newEnv(t, func(c *session.Config) {
		c.ProviderLogout = func(_ context.Context, ts oidc.TokenSet) (string, error) {
			gotTokens = ts
			return "https://sso.example/logout?id_token_hint=h", hookErr
		}
	})
	c := e.login("alice")
	tok := e.csrfToken(c)

	rec := e.do("POST", "/auth/logout", cookie(c), origin(testOrigin), csrf(tok))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"redirect":"https://sso.example/logout?id_token_hint=h"`) {
		t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
	}
	if gotTokens.IDToken != secretID {
		t.Errorf("hook got %+v", gotTokens)
	}

	c2 := e.login("alice")
	hookErr = errors.New("keycloak unreachable")
	rec = e.do("POST", "/auth/logout", cookie(c2), origin(testOrigin), csrf(e.csrfToken(c2)))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("local logout must not depend on the provider: %d", rec.Code)
	}
	if rec := e.whoami(c2); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session survived a failed provider logout: %d", rec.Code)
	}
}

func TestMutationsNeedAValidCSRFTokenBoundToTheSession(t *testing.T) {
	e := newEnv(t)
	alice := e.login("alice")
	bob := e.login("bob")
	aliceTok, bobTok := e.csrfToken(alice), e.csrfToken(bob)
	if aliceTok == bobTok {
		t.Fatal("CSRF tokens are not session specific")
	}

	cases := []struct {
		name string
		rec  *httptest.ResponseRecorder
		want int
	}{
		{"valid", e.mutate(alice, aliceTok, testOrigin), http.StatusOK},
		{"missing", e.mutate(alice, "", testOrigin), http.StatusForbidden},
		{"wrong", e.mutate(alice, "nope", testOrigin), http.StatusForbidden},
		{"another session's", e.mutate(alice, bobTok, testOrigin), http.StatusForbidden},
		{"token as cookie only", e.do("POST", "/api/mutate", cookie(alice), cookie(&http.Cookie{Name: "csrf", Value: aliceTok}), origin(testOrigin)), http.StatusForbidden},
	}
	for _, tc := range cases {
		if tc.rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, tc.rec.Code, tc.want)
		}
	}
	if rec := e.whoami(alice); rec.Code != http.StatusOK {
		t.Errorf("safe methods must not need a token: %d", rec.Code)
	}
}

func TestCSRFTokenSurvivesRotation(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	tok := e.csrfToken(c)
	e.clock.Advance(16 * time.Minute)
	fresh := maybeSessionCookie(e.whoami(c))

	if rec := e.mutate(fresh, tok, testOrigin); rec.Code != http.StatusOK {
		t.Fatalf("token invalidated by rotation: %d", rec.Code)
	}
}

func TestMutationsCheckTheOrigin(t *testing.T) {
	e := newEnv(t, func(c *session.Config) {
		c.AllowedOrigins = []string{testOrigin, "https://Other.Example:8443"}
	})
	c := e.login("alice")
	tok := e.csrfToken(c)
	post := func(opts ...reqOpt) int {
		return e.do("POST", "/api/mutate", append([]reqOpt{cookie(c), csrf(tok)}, opts...)...).Code
	}

	cases := []struct {
		name string
		got  int
		want int
	}{
		{"allowed", post(origin(testOrigin)), 200},
		{"allowed, normalised", post(origin("https://other.example:8443")), 200},
		{"foreign", post(origin("https://evil.example")), 403},
		{"subdomain", post(origin("https://x.canvas.example")), 403},
		{"other scheme", post(origin("http://canvas.example")), 403},
		{"other port", post(origin("https://canvas.example:444")), 403},
		{"null", post(origin("null")), 403},
		{"absent and no fetch metadata", post(), 403},
		{"absent, same-origin fetch metadata", post(header("Sec-Fetch-Site", "same-origin")), 200},
		{"absent, cross-site fetch metadata", post(header("Sec-Fetch-Site", "cross-site")), 403},
		{"two origins", post(origin(testOrigin), addHeader("Origin", "https://evil.example")), 403},
		{"valid origin does not excuse a foreign one", post(origin("https://evil.example"), header("Sec-Fetch-Site", "same-origin")), 403},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

func TestMutationWithoutSessionReachesTheHandlerWhichRefusesIt(t *testing.T) {
	e := newEnv(t)
	rec := e.do("POST", "/api/mutate", origin(testOrigin))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestStoreOutageFailsClosedAndKeepsTheCookie(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	tok := e.csrfToken(c)
	e.store.failing.Store(true)

	rec := e.whoami(c)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("read during outage: %d", rec.Code)
	}
	if maybeSessionCookie(rec) != nil {
		t.Error("cookie must not be cleared because of a storage outage")
	}
	if rec := e.mutate(c, tok, testOrigin); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("mutation during outage: %d", rec.Code)
	}
	e.store.failing.Store(false)
	if rec := e.whoami(c); rec.Code != http.StatusOK {
		t.Fatalf("session lost after the outage: %d", rec.Code)
	}
}

func TestCreateSessionFailsWhenTheStoreCannotCreate(t *testing.T) {
	e := newEnv(t, func(c *session.Config) { c.Store = session.NewMemoryStore(1) })
	e.login("alice")

	rec := e.do("GET", "/auth/callback?sub=bob")
	if rec.Code != http.StatusInternalServerError || maybeSessionCookie(rec) != nil {
		t.Fatalf("status %d, cookie %v", rec.Code, maybeSessionCookie(rec))
	}
}

func TestCreateSessionRecyclesExpiredSessionsWhenTheStoreIsFull(t *testing.T) {
	e := newEnv(t, func(c *session.Config) { c.Store = session.NewMemoryStore(1) })
	e.login("alice")
	e.clock.Advance(time.Hour) // alice is idle

	if rec := e.do("GET", "/auth/callback?sub=bob"); rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestSessionHandlerExposesProfileAndCSRFTokenButNoSecret(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")

	rec := e.do("GET", "/auth/session", cookie(c))
	body := rec.Body.String()
	for _, want := range []string{`"subject":"alice"`, `"email":"alice@example.org"`, `"csrf_token":"`, `"expires_at":"`} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %s: %s", want, body)
		}
	}
	for _, secret := range []string{secretAccess, secretRefresh, secretID, c.Value, "secret-claim"} {
		if strings.Contains(body, secret) {
			t.Errorf("body leaks %q", secret)
		}
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	if rec := e.do("GET", "/auth/session"); rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != `Session realm="canvas"` {
		t.Errorf("anonymous: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
}

func TestPurgeRemovesExpiredAndIdleSessionsFromTheStore(t *testing.T) {
	e := newEnv(t)
	e.login("alice")
	e.clock.Advance(time.Hour)
	live := e.login("bob")

	if err := e.m.Purge(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.GetByID(context.Background(), e.store.created[0].ID); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("idle session kept: %v", err)
	}
	if rec := e.whoami(live); rec.Code != http.StatusOK {
		t.Errorf("live session purged: %d", rec.Code)
	}
}

func TestRevokeSubjectEndsEverySessionOfThatUserOnly(t *testing.T) {
	e := newEnv(t)
	a1, a2, bob := e.login("alice"), e.login("alice"), e.login("bob")

	if err := e.m.RevokeSubject(context.Background(), "https://sso.example/realms/r", "alice"); err != nil {
		t.Fatal(err)
	}
	for i, c := range []*http.Cookie{a1, a2} {
		if rec := e.whoami(c); rec.Code != http.StatusUnauthorized {
			t.Errorf("alice session %d survived: %d", i, rec.Code)
		}
	}
	if rec := e.whoami(bob); rec.Code != http.StatusOK {
		t.Errorf("bob was revoked: %d", rec.Code)
	}
}

func TestInsecureCookiesAreOptInForPlainHTTPDevelopment(t *testing.T) {
	e := newEnv(t, func(c *session.Config) { c.AllowInsecureCookies = true })
	rec := e.do("GET", "/auth/callback?sub=alice")
	var c *http.Cookie
	for _, x := range rec.Result().Cookies() {
		if x.Name == "gateway-session" {
			c = x
		}
	}
	if c == nil || c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("dev cookie: %+v", c)
	}
}

func TestNewRejectsUnsafeConfiguration(t *testing.T) {
	good := func() session.Config {
		return session.Config{
			Store: session.NewMemoryStore(1), TokenKey: bytes.Repeat([]byte{1}, 32),
			AllowedOrigins: []string{testOrigin},
		}
	}
	if _, err := session.New(good()); err != nil {
		t.Fatalf("defaults must be valid: %v", err)
	}
	bad := map[string]func(*session.Config){
		"no store":              func(c *session.Config) { c.Store = nil },
		"short key":             func(c *session.Config) { c.TokenKey = []byte("short") },
		"no origin":             func(c *session.Config) { c.AllowedOrigins = nil },
		"origin with path":      func(c *session.Config) { c.AllowedOrigins = []string{"https://a.example/x"} },
		"origin wildcard":       func(c *session.Config) { c.AllowedOrigins = []string{"*"} },
		"origin plain http":     func(c *session.Config) { c.AllowedOrigins = []string{"http://a.example"} },
		"idle above absolute":   func(c *session.Config) { c.IdleTTL, c.AbsoluteTTL = 2*time.Hour, time.Hour },
		"touch above idle/2":    func(c *session.Config) { c.IdleTTL, c.TouchInterval = 10*time.Minute, 6*time.Minute },
		"rotate above absolute": func(c *session.Config) { c.AbsoluteTTL, c.RotateAfter = time.Hour, 2*time.Hour },
		"negative ttl":          func(c *session.Config) { c.IdleTTL = -time.Second },
	}
	for name, mutate := range bad {
		cfg := good()
		mutate(&cfg)
		if _, err := session.New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Plain http origins are fine for loopback development.
	cfg := good()
	cfg.AllowedOrigins = []string{"http://localhost:3000"}
	cfg.AllowInsecureCookies = true
	if _, err := session.New(cfg); err != nil {
		t.Errorf("loopback dev origin refused: %v", err)
	}
}

func TestLogsNeverContainSecrets(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	e.whoami(c)
	e.whoami(&http.Cookie{Name: cookieName, Value: strings.Repeat("A", 43)})
	e.do("POST", "/api/mutate", cookie(c), origin("https://evil.example"))
	e.clock.Advance(time.Hour)
	e.whoami(c)

	out := e.logs.String()
	for _, secret := range []string{secretAccess, secretRefresh, secretID, c.Value} {
		if strings.Contains(out, secret) {
			t.Errorf("log leaks %q:\n%s", secret, out)
		}
	}
}

func TestRevocationBetweenMiddlewareAndStreamPreventsDispatch(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	req := httptest.NewRequest("GET", "/stream", nil)
	req.AddCookie(c)
	origin(testOrigin)(req)
	w := httptest.NewRecorder()
	e.m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := e.m.RevokeSubject(r.Context(), testLogin("alice").Identity.Issuer, "alice"); err != nil {
			t.Fatal(err)
		}
		e.m.Stream(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("revoked stream dispatched")
		})).ServeHTTP(w, r)
	})).ServeHTTP(w, req)
	if w.Code != 401 || e.m.ActiveFlows() != 0 {
		t.Fatalf("status %d, active %d", w.Code, e.m.ActiveFlows())
	}
}

type failedDelete struct{ session.Store }

func (s failedDelete) Revoke(context.Context, string) error { return errStoreDown }

func TestLogoutKeepsCookieForRetryWhenDeleteFails(t *testing.T) {
	for _, scenario := range []string{"current", "previous after grace"} {
		t.Run(scenario, func(t *testing.T) {
			e := newEnv(t)
			c := e.login("alice")
			token := e.csrfToken(c)
			current := c
			if scenario == "previous after grace" {
				e.clock.Advance(16 * time.Minute)
				current = sessionCookie(t, e.whoami(c))
				e.clock.Advance(11 * time.Second)
			}
			store := e.store.Store
			e.store.Store = failedDelete{store}
			logout := func() *httptest.ResponseRecorder {
				return e.do("POST", "/auth/logout", cookie(c), origin(testOrigin), csrf(token))
			}
			if w := logout(); w.Code != 503 || maybeSessionCookie(w) != nil {
				t.Errorf("failed logout lost cookie, status %d", w.Code)
			}
			e.store.Store = store
			if w := logout(); w.Code != 204 || sessionCookie(t, w).MaxAge >= 0 {
				t.Fatal("logout retry failed")
			}
			if w := e.whoami(current); w.Code != http.StatusUnauthorized {
				t.Fatalf("current cookie survived logout retry: %d", w.Code)
			}
		})
	}
}

type touchedDuringRead struct{ session.Store }

func (s touchedDuringRead) GetByKey(ctx context.Context, key string) (session.Record, error) {
	rec, err := s.Store.GetByKey(ctx, key)
	if err == nil {
		err = s.Store.Touch(ctx, rec.ID, rec.LastSeenAt.Add(29*time.Minute))
	}
	return rec, err
}

func TestIdleCheckPreservesConcurrentActivity(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	e.clock.Advance(31 * time.Minute)
	e.store.Store = touchedDuringRead{e.store.Store}
	if w := e.whoami(c); w.Code != 200 {
		t.Fatalf("renewed session expired: %d", w.Code)
	}
}
