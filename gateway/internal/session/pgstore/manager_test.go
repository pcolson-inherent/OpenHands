package pgstore_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	accounts "github.com/pcolson-inherent/openhands/gateway/internal/provision/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/session"
	"github.com/pcolson-inherent/openhands/gateway/internal/session/pgstore"
)

const (
	secretAccess  = "access-token-secret-AAAA"
	secretRefresh = "refresh-token-secret-BBBB"
	secretID      = "header.id-token-secret-CCCC.sig"
)

// TestManagerOnTheDurableStoreAcrossReplicas drives the real session.Manager,
// with the sealing of #6, over this store: a login on one replica is served by
// another, the cookie rotates, a replayed cookie revokes the session, and the
// database never holds a token or a cookie value in clear.
func TestManagerOnTheDurableStoreAcrossReplicas(t *testing.T) {
	ctx := context.Background()
	db := emptyDB(t, 20)
	mustExec(t, db, readMigration(t, "0001_identity_tenancy.up.sql"))
	mustExec(t, db, readMigration(t, "0003_sessions.up.sql"))
	c := &clock{t: time.Now()}
	tokenKey := bytes.Repeat([]byte{3}, 32)
	newManager := func() *session.Manager {
		m, err := session.New(session.Config{
			Store:          newSessionStore(t, db, pgstore.SessionOptions{}),
			TokenKey:       tokenKey,
			AllowedOrigins: []string{"https://canvas.example"},
			Now:            c.now,
		})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	a, b := newManager(), newManager()

	// Provision and open a session on replica A against the same database.
	store, err := accounts.New(db)
	if err != nil {
		t.Fatal(err)
	}
	p, err := provision.New(store, provision.PolicyBoth)
	if err != nil {
		t.Fatal(err)
	}
	creator, err := provision.NewSessionCreator(p, a)
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	err = creator.CreateSession(ctx, rr, httptest.NewRequest("GET", "/auth/callback", nil), oidc.Login{
		Identity: oidc.Identity{Issuer: issuer, Subject: "alice", Email: "alice@example.org"},
		Tokens:   oidc.TokenSet{AccessToken: secretAccess, RefreshToken: secretRefresh, IDToken: secretID},
	})
	if err != nil {
		t.Fatal(err)
	}
	var owner bool
	err = db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM external_references e
		JOIN tenants t ON t.personal_owner_user_id = e.user_id
		JOIN memberships m ON m.tenant_id = t.id AND m.user_id = e.user_id
		WHERE e.issuer = $1 AND e.subject = $2 AND t.kind = 'personal' AND m.role = 'owner'
	)`, issuer, "alice").Scan(&owner)
	if err != nil || !owner {
		t.Fatalf("missing personal owner after login: %v", err)
	}
	cookies := rr.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %v", cookies)
	}
	cookie := cookies[0]

	// Nothing secret reached the database: not the tokens, not the cookie value.
	dump := rawDump(t, db, "web_sessions", "web_session_keys")
	for name, secret := range map[string]string{
		"access token": secretAccess, "refresh token": secretRefresh, "id token": secretID, "cookie value": cookie.Value,
	} {
		if strings.Contains(dump, secret) {
			t.Errorf("the %s is stored in clear", name)
		}
	}

	whoami := func(m *session.Manager, c *http.Cookie) (int, []*http.Cookie, map[string]any) {
		h := m.Middleware(m.SessionHandler())
		req := httptest.NewRequest("GET", "/auth/session", nil)
		req.AddCookie(c)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, w.Result().Cookies(), body
	}

	// Replica B serves the session replica A created.
	if code, _, body := whoami(b, cookie); code != http.StatusOK {
		t.Fatalf("replica B refuses the session: %d %v", code, body)
	}

	// After RotateAfter the cookie is replaced; the old value still works within
	// the grace period, on any replica.
	c.advance(16 * time.Minute)
	code, set, _ := whoami(b, cookie)
	if code != http.StatusOK || len(set) == 0 || set[0].Value == cookie.Value || set[0].Value == "" {
		t.Fatalf("rotation: %d %v", code, set)
	}
	rotated := set[0]
	if code, recovered, _ := whoami(a, cookie); code != http.StatusOK || len(recovered) != 1 || recovered[0].Value != rotated.Value {
		t.Fatalf("the previous cookie is refused within the grace period: %d", code)
	}
	if code, _, _ := whoami(a, rotated); code != http.StatusOK {
		t.Fatalf("the new cookie is refused: %d", code)
	}
	if dump := rawDump(t, db, "web_sessions", "web_session_keys"); strings.Contains(dump, rotated.Value) || strings.Contains(dump, cookie.Value) {
		t.Error("a cookie value reached the database after rotation")
	}

	// A copy of the old value presented after the grace is a replay: the whole
	// session ends, on every replica.
	c.advance(time.Minute)
	if code, _, _ := whoami(b, cookie); code != http.StatusUnauthorized {
		t.Fatalf("replayed cookie: %d", code)
	}
	if code, _, _ := whoami(a, rotated); code != http.StatusUnauthorized {
		t.Fatalf("the session survives a replay: %d", code)
	}
	if n := count(t, db, "web_sessions") + count(t, db, "web_session_keys"); n != 0 {
		t.Fatalf("%d rows survive the revocation", n)
	}
}
