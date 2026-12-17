package oidc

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

const testClientID = "openhands-gateway"

// fakeProvider is a local OpenID Provider good enough to run the complete
// Authorization Code + PKCE flow: discovery, JWKS, authorize and token
// endpoints. The token endpoint enforces PKCE (S256) and single-use codes the
// way Keycloak does, and every claim of the issued ID token can be tampered
// with per test through mint.
type fakeProvider struct {
	t      *testing.T
	server *httptest.Server
	key    *rsa.PrivateKey
	kid    string

	mu    sync.Mutex
	codes map[string]*issuedCode
	// mint lets a test tweak the claims of the next ID tokens, and return a
	// non-empty alg (and optionally another key) to change how they are signed.
	// nil means "well-formed token".
	mint func(req mintRequest, claims map[string]any) (signWith *rsa.PrivateKey, alg string)
	// accessToken is returned by the token endpoint.
	accessToken string
	// tokenCalls counts hits on the token endpoint.
	tokenCalls int
}

type issuedCode struct {
	clientID      string
	redirectURI   string
	challenge     string
	nonce         string
	used          bool
	authorizeSeen url.Values
}

type mintRequest struct {
	Nonce       string
	AccessToken string
}

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProvider{
		t:           t,
		key:         key,
		kid:         "key-1",
		codes:       map[string]*issuedCode{},
		accessToken: "access-token-secret-value",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("/protocol/openid-connect/certs", p.jwks)
	mux.HandleFunc("/protocol/openid-connect/auth", p.authorize)
	mux.HandleFunc("/protocol/openid-connect/token", p.token)
	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

func (p *fakeProvider) issuer() string { return p.server.URL }

func (p *fakeProvider) discovery(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                p.issuer(),
		"authorization_endpoint":                p.issuer() + "/protocol/openid-connect/auth",
		"token_endpoint":                        p.issuer() + "/protocol/openid-connect/token",
		"jwks_uri":                              p.issuer() + "/protocol/openid-connect/certs",
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func (p *fakeProvider) jwks(w http.ResponseWriter, _ *http.Request) {
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &p.key.PublicKey, KeyID: p.kid, Algorithm: "RS256", Use: "sig",
	}}}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(set)
}

// authorize plays the user: it immediately "authenticates" and redirects to
// the client's redirect_uri with a code and the untouched state.
func (p *fakeProvider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("response_type") != "code" || q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	code := randString()
	p.mu.Lock()
	p.codes[code] = &issuedCode{
		clientID:      q.Get("client_id"),
		redirectURI:   q.Get("redirect_uri"),
		challenge:     q.Get("code_challenge"),
		nonce:         q.Get("nonce"),
		authorizeSeen: q,
	}
	p.mu.Unlock()
	target, _ := url.Parse(q.Get("redirect_uri"))
	v := target.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	v.Set("iss", p.issuer())
	target.RawQuery = v.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func (p *fakeProvider) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	p.mu.Lock()
	p.tokenCalls++
	c, ok := p.codes[r.PostForm.Get("code")]
	if !ok || c.used {
		p.mu.Unlock()
		oauthError(w, "invalid_grant")
		return
	}
	c.used = true
	mint := p.mint
	p.mu.Unlock()

	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge ||
		r.PostForm.Get("redirect_uri") != c.redirectURI {
		oauthError(w, "invalid_grant")
		return
	}

	claims := map[string]any{
		"iss":                p.issuer(),
		"sub":                "user-1234",
		"aud":                testClientID,
		"azp":                testClientID,
		"exp":                time.Now().Add(5 * time.Minute).Unix(),
		"iat":                time.Now().Unix(),
		"nonce":              c.nonce,
		"email":              "alice@example.org",
		"email_verified":     true,
		"preferred_username": "alice",
		"groups":             []string{"/tenant-a"},
		"realm_access":       map[string]any{"roles": []string{"developer"}},
	}
	signKey, alg := p.key, "RS256"
	if mint != nil {
		if k, a := mint(mintRequest{Nonce: c.nonce, AccessToken: p.accessToken}, claims); a != "" {
			alg = a
			if k != nil {
				signKey = k
			}
		}
	}
	idToken := p.sign(signKey, alg, claims)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	resp := map[string]any{
		"access_token":  p.accessToken,
		"token_type":    "Bearer",
		"refresh_token": "refresh-token-secret-value",
		"expires_in":    300,
	}
	if idToken != "" {
		resp["id_token"] = idToken
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (p *fakeProvider) sign(key *rsa.PrivateKey, alg string, claims map[string]any) string {
	if claims["__omit_id_token"] != nil {
		return ""
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.SignatureAlgorithm(alg), Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", p.kid),
	)
	if err != nil {
		p.t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		p.t.Fatal(err)
	}
	return raw
}

func (p *fakeProvider) setMint(f func(req mintRequest, claims map[string]any) (*rsa.PrivateKey, string)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mint = f
}

func (p *fakeProvider) tokenEndpointCalls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tokenCalls
}

func oauthError(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func randString() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// atHash computes the OIDC at_hash claim for RS256.
func atHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}
