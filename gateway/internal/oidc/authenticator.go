package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// stateLen is the length of a base64url encoded 32 byte random value.
const stateLen = 43

// Authenticator runs the Authorization Code flow with PKCE against Keycloak
// (or any OpenID Provider) and hands verified logins to a SessionCreator.
type Authenticator struct {
	cfg          Config
	callbackPath string

	mu       sync.Mutex
	provider *provider
	starts   loginWindow
}

type provider struct {
	oauth    *oauth2.Config
	verifier *gooidc.IDTokenVerifier
}

// New validates cfg and returns an Authenticator. It does not contact the
// provider: discovery happens lazily on the first login, and is retried until
// it succeeds, so the gateway can start while Keycloak is down (logins then
// answer 503).
func New(cfg Config) (*Authenticator, error) {
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	ru, _ := url.Parse(cfg.RedirectURL)
	return &Authenticator{cfg: cfg, callbackPath: ru.Path}, nil
}

// LoginHandler starts a login: GET only, optional ?return_to=/local/path.
func (a *Authenticator) LoginHandler() http.Handler { return http.HandlerFunc(a.login) }

// CallbackHandler completes a login. It must be served at Config.RedirectURL.
func (a *Authenticator) CallbackHandler() http.Handler { return http.HandlerFunc(a.callback) }

func (a *Authenticator) discover() (*provider, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.provider != nil {
		return a.provider, nil
	}
	// Not the request context: go-oidc keeps this context for its JWKS cache.
	ctx := gooidc.ClientContext(context.Background(), a.cfg.HTTPClient)
	p, err := gooidc.NewProvider(ctx, a.cfg.Issuer)
	if err != nil {
		return nil, err
	}
	a.provider = &provider{
		oauth: &oauth2.Config{
			ClientID:     a.cfg.ClientID,
			ClientSecret: a.cfg.ClientSecret,
			RedirectURL:  a.cfg.RedirectURL,
			Endpoint:     p.Endpoint(),
			Scopes:       a.cfg.Scopes,
		},
		// Signature, issuer, expiry and audience (= ClientID) are checked by
		// the library; nonce, azp and at_hash are checked in verifyIDToken.
		verifier: p.Verifier(&gooidc.Config{
			ClientID:             a.cfg.ClientID,
			SupportedSigningAlgs: a.cfg.SigningAlgs,
			Now:                  a.cfg.Now,
		}),
	}
	return a.provider, nil
}

// Limit starts before discovery or transaction allocation. Use the socket
// peer, never forwarding headers provided by the browser. The fixed window
// bounds both memory and the lifetime of stored peer addresses.
type loginWindow struct {
	mu     sync.Mutex
	until  time.Time
	total  int
	counts map[netip.Addr]int
}

func (l *loginWindow) allow(remote string, now time.Time, perPeer, total int) bool {
	peer, err := netip.ParseAddrPort(remote)
	if err != nil {
		return false
	}
	ip := peer.Addr().Unmap()
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.until) {
		l.until = now.Add(time.Minute)
		l.total = 0
		l.counts = make(map[netip.Addr]int)
	}
	n := l.counts[ip]
	if n >= perPeer || l.total >= total {
		return false
	}
	l.total++
	l.counts[ip] = n + 1
	return true
}

// ---- /login ----------------------------------------------------------------

func (a *Authenticator) login(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	if r.Method != http.MethodGet {
		methodNotAllowed(w)
		return
	}
	if !a.starts.allow(r.RemoteAddr, a.cfg.Now(), a.cfg.LoginStartsPerPeer, a.cfg.LoginStartsTotal) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many login attempts", http.StatusTooManyRequests)
		return
	}
	p, err := a.discover()
	if err != nil {
		a.cfg.Logger.Error("oidc: provider discovery failed")
		http.Error(w, "identity provider unavailable", http.StatusServiceUnavailable)
		return
	}

	state, nonce, binding := randomToken(), randomToken(), randomToken()
	verifier := oauth2.GenerateVerifier()
	tx := Transaction{
		Nonce:        nonce,
		CodeVerifier: verifier,
		ReturnTo:     a.returnTo(r.URL.Query().Get("return_to")),
		BindingHash:  sha256.Sum256([]byte(binding)),
		ExpiresAt:    a.cfg.Now().Add(a.cfg.TransactionTTL),
	}
	if err := a.cfg.Store.Save(r.Context(), storeKey(state), tx); err != nil {
		message := "login storage unavailable"
		if errors.Is(err, ErrStoreFull) {
			message = "too many pending logins"
		}
		a.cfg.Logger.Error("oidc: " + message)
		http.Error(w, message, http.StatusServiceUnavailable)
		return
	}

	http.SetCookie(w, a.cookie(state, binding, int(a.cfg.TransactionTTL/time.Second)))
	http.Redirect(w, r, p.oauth.AuthCodeURL(state,
		oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("nonce", nonce),
	), http.StatusFound)
}

// ---- /callback -------------------------------------------------------------

func (a *Authenticator) callback(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	if r.Method != http.MethodGet {
		methodNotAllowed(w)
		return
	}
	q := r.URL.Query()

	// 1. The state must look like ours and the browser must hold the matching
	//    cookie. Junk is refused without touching any pending login.
	state := q.Get("state")
	if !validState(state) {
		a.reject(w, http.StatusBadRequest, "invalid state")
		return
	}
	binding, err := r.Cookie(a.cookieName(state))
	if err != nil || binding.Value == "" {
		a.reject(w, http.StatusBadRequest, "login not started in this browser")
		return
	}
	providerError := q.Get("error")
	code := q.Get("code")
	if providerError == "" && code == "" {
		a.reject(w, http.StatusBadRequest, "missing code")
		return
	}

	// 2. Consume the transaction: atomic and single use. From here on the
	//    state is burned whatever the outcome.
	tx, err := a.cfg.Store.Take(r.Context(), storeKey(state))
	http.SetCookie(w, a.cookie(state, "", -1))
	if err != nil {
		if !errors.Is(err, ErrTransactionNotFound) {
			a.cfg.Logger.Error("oidc: transaction store failure")
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		a.reject(w, http.StatusBadRequest, "unknown or already used state")
		return
	}
	got := sha256.Sum256([]byte(binding.Value))
	if subtle.ConstantTimeCompare(got[:], tx.BindingHash[:]) != 1 {
		a.reject(w, http.StatusBadRequest, "state not bound to this browser")
		return
	}
	if !tx.ExpiresAt.After(a.cfg.Now()) {
		a.reject(w, http.StatusBadRequest, "login expired")
		return
	}
	if providerError != "" {
		a.reject(w, http.StatusUnauthorized, "authentication refused")
		return
	}
	// RFC 9207: when the provider identifies itself, it must be ours.
	if iss := q.Get("iss"); iss != "" && iss != a.cfg.Issuer {
		a.reject(w, http.StatusUnauthorized, "authentication failed")
		return
	}

	p, err := a.discover()
	if err != nil {
		a.cfg.Logger.Error("oidc: provider discovery failed")
		http.Error(w, "identity provider unavailable", http.StatusServiceUnavailable)
		return
	}

	// 3. Exchange the code, proving possession of the PKCE verifier.
	ctx := gooidc.ClientContext(r.Context(), a.cfg.HTTPClient)
	token, err := p.oauth.Exchange(ctx, code, oauth2.VerifierOption(tx.CodeVerifier))
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) {
			a.reject(w, http.StatusUnauthorized, "authentication failed")
			return
		}
		a.cfg.Logger.Error("oidc: token exchange failed")
		http.Error(w, "identity provider unavailable", http.StatusBadGateway)
		return
	}

	// 4. Verify the ID token.
	id, rawID, err := a.verifyIDToken(ctx, p, token, tx.Nonce)
	if err != nil {
		a.reject(w, http.StatusUnauthorized, "authentication failed")
		return
	}

	// 5. Optional authorisation, then the session layer.
	if a.cfg.Policy != nil {
		if err := a.cfg.Policy(r.Context(), id); err != nil {
			a.reject(w, http.StatusForbidden, "access denied")
			return
		}
	}
	login := Login{
		Identity: id,
		Tokens: TokenSet{
			AccessToken:  token.AccessToken,
			RefreshToken: token.RefreshToken,
			IDToken:      rawID,
			Expiry:       token.Expiry,
		},
		ReturnTo: tx.ReturnTo,
	}
	if scope, ok := token.Extra("scope").(string); ok {
		login.Tokens.Scope = scope
	}
	if err := a.cfg.Sessions.CreateSession(r.Context(), w, r, login); err != nil {
		// Drop anything the session layer may have put on the response.
		w.Header().Del("Set-Cookie")
		http.SetCookie(w, a.cookie(state, "", -1))
		if errors.Is(err, ErrSessionCapacity) {
			a.cfg.Logger.Error("oidc: session capacity reached")
			http.Error(w, "session capacity reached", http.StatusServiceUnavailable)
			return
		}
		a.cfg.Logger.Error("oidc: session creation failed")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, tx.ReturnTo, http.StatusFound)
}

type idClaims struct {
	AuthorizedParty   string   `json:"azp"`
	AtHash            string   `json:"at_hash"`
	AuthTime          int64    `json:"auth_time"`
	SessionID         string   `json:"sid"`
	Email             string   `json:"email"`
	EmailVerified     bool     `json:"email_verified"`
	Name              string   `json:"name"`
	PreferredUsername string   `json:"preferred_username"`
	Groups            []string `json:"groups"`
	RealmAccess       struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
}

// verifyIDToken checks what go-oidc does not: nonce, subject, azp and at_hash.
// Signature, issuer, audience and expiry are checked by Verify.
func (a *Authenticator) verifyIDToken(ctx context.Context, p *provider, token *oauth2.Token, nonce string) (Identity, string, error) {
	raw, _ := token.Extra("id_token").(string)
	if raw == "" {
		return Identity{}, "", errors.New("token response has no id_token")
	}
	idt, err := p.verifier.Verify(ctx, raw)
	if err != nil {
		return Identity{}, "", fmt.Errorf("id token rejected: %w", err)
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(nonce)) != 1 {
		return Identity{}, "", errors.New("id token nonce mismatch")
	}
	if idt.Subject == "" {
		return Identity{}, "", errors.New("id token has no subject")
	}
	var c idClaims
	if err := idt.Claims(&c); err != nil {
		return Identity{}, "", fmt.Errorf("id token claims: %w", err)
	}
	// Verify already requires ClientID. No additional audience is trusted.
	if len(idt.Audience) != 1 {
		return Identity{}, "", errors.New("id token must have exactly one audience")
	}
	if c.AuthorizedParty != "" && c.AuthorizedParty != a.cfg.ClientID {
		return Identity{}, "", errors.New("id token azp does not match the client")
	}
	if c.AtHash != "" {
		if err := idt.VerifyAccessToken(token.AccessToken); err != nil {
			return Identity{}, "", fmt.Errorf("access token: %w", err)
		}
	}
	var all map[string]any
	if err := idt.Claims(&all); err != nil {
		return Identity{}, "", fmt.Errorf("id token claims: %w", err)
	}
	id := Identity{
		Issuer:            idt.Issuer,
		Subject:           idt.Subject,
		Email:             c.Email,
		EmailVerified:     c.EmailVerified,
		Name:              c.Name,
		PreferredUsername: c.PreferredUsername,
		Groups:            c.Groups,
		RealmRoles:        c.RealmAccess.Roles,
		SessionID:         c.SessionID,
		ExpiresAt:         idt.Expiry,
		Claims:            all,
	}
	if c.AuthTime > 0 {
		id.AuthTime = time.Unix(c.AuthTime, 0)
	}
	return id, raw, nil
}

// ---- helpers ---------------------------------------------------------------

// Only log static reasons. Provider and session errors may contain secrets.
func (a *Authenticator) reject(w http.ResponseWriter, status int, public string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Session realm="canvas"`)
	}
	a.cfg.Logger.Warn("oidc: callback rejected", "status", status, "reason", public)
	http.Error(w, public, status)
}

func secureHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
}

func methodNotAllowed(w http.ResponseWriter) {
	w.Header().Set("Allow", http.MethodGet)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// cookieName is per state so that two tabs can log in concurrently. The state
// is not a secret from its own browser.
func (a *Authenticator) cookieName(state string) string {
	name := "oidc-tx-" + state[:16]
	if !a.cfg.AllowInsecureCookies {
		name = "__Secure-" + name
	}
	return name
}

// cookie holds the browser binding secret. SameSite=Lax is required: the
// callback is a cross-site top-level navigation coming from Keycloak.
func (a *Authenticator) cookie(state, value string, maxAge int) *http.Cookie {
	if maxAge < 0 {
		maxAge = -1
	}
	return &http.Cookie{
		Name:     a.cookieName(state),
		Value:    value,
		Path:     a.callbackPath,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   !a.cfg.AllowInsecureCookies,
		SameSite: http.SameSiteLaxMode,
	}
}

func (a *Authenticator) returnTo(raw string) string {
	if raw != "" && isLocalPath(raw) {
		return raw
	}
	return a.cfg.DefaultReturnTo
}

// isLocalPath accepts only absolute paths on this origin: no scheme, no host,
// no protocol-relative "//", no backslash and no control characters.
func isLocalPath(p string) bool {
	if len(p) == 0 || p[0] != '/' || (len(p) > 1 && (p[1] == '/' || p[1] == '\\')) {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f || p[i] == '\\' {
			return false
		}
	}
	u, err := url.Parse(p)
	return err == nil && u.Scheme == "" && u.Host == ""
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("oidc: crypto/rand unavailable: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func validState(s string) bool {
	if len(s) != stateLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func storeKey(state string) string {
	sum := sha256.Sum256([]byte(state))
	return hex.EncodeToString(sum[:])
}
