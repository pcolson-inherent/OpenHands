package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	testClientID     = "openhands-gateway"
	testClientSecret = "client-secret-canary"
	// Provider tokens the gateway must keep sealed in the database.
	testAccessToken  = "access-token-canary"
	testRefreshToken = "refresh-token-canary"
)

// fakeProvider is a TLS OpenID Provider: discovery, JWKS, an authorize
// endpoint that signs the user in at once and a token endpoint that enforces
// single-use codes, PKCE S256 and the client secret.
type fakeProvider struct {
	server *httptest.Server
	key    *rsa.PrivateKey

	mu      sync.Mutex
	subject string
	groups  []string
	codes   map[string]*issuedCode
}

type issuedCode struct {
	redirectURI, challenge, nonce string
	used                          bool
}

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProvider{key: key, subject: "user-1", groups: []string{"/team-a"}, codes: map[string]*issuedCode{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/openhands/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("/certs", p.jwks)
	mux.HandleFunc("/auth", p.authorize)
	mux.HandleFunc("/token", p.token)
	p.server = httptest.NewTLSServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

func (p *fakeProvider) issuer() string { return p.server.URL + "/realms/openhands" }

// loginAs sets the identity the next logins are issued for.
func (p *fakeProvider) loginAs(subject string, groups ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.subject, p.groups = subject, groups
}

func (p *fakeProvider) discovery(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer": p.issuer(), "authorization_endpoint": p.server.URL + "/auth", "token_endpoint": p.server.URL + "/token",
		"jwks_uri": p.server.URL + "/certs", "id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported": []string{"S256"},
	})
}

func (p *fakeProvider) jwks(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
}

func (p *fakeProvider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("response_type") != "code" || q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" || q.Get("client_id") != testClientID {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	code := "code-" + q.Get("state")
	p.mu.Lock()
	p.codes[code] = &issuedCode{redirectURI: q.Get("redirect_uri"), challenge: q.Get("code_challenge"), nonce: q.Get("nonce")}
	p.mu.Unlock()
	u, _ := url.Parse(q.Get("redirect_uri"))
	v := u.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	v.Set("iss", p.issuer())
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func oauthError(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
}

func (p *fakeProvider) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id, secret, basic := r.BasicAuth()
	if !basic {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != testClientID || secret != testClientSecret {
		oauthError(w)
		return
	}
	p.mu.Lock()
	c, ok := p.codes[r.PostForm.Get("code")]
	if !ok || c.used {
		p.mu.Unlock()
		oauthError(w)
		return
	}
	c.used = true
	subject, groups := p.subject, p.groups
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge || r.PostForm.Get("redirect_uri") != c.redirectURI {
		oauthError(w)
		return
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	idToken, err := jwt.Signed(signer).Claims(map[string]any{
		"iss": p.issuer(), "sub": subject, "aud": testClientID, "azp": testClientID, "nonce": c.nonce,
		"email": subject + "@example.org", "email_verified": true, "groups": groups, "sid": "kc-session",
		"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
	}).Serialize()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": testAccessToken, "refresh_token": testRefreshToken, "token_type": "Bearer",
		"expires_in": 300, "id_token": idToken,
	})
}
