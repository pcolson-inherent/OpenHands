package oidc

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"time"
)

// Default login budgets per one-minute window on a single replica.
const (
	DefaultLoginStartsPerPeer = 60
	DefaultLoginStartsTotal   = 800
)

// Config configures an Authenticator.
type Config struct {
	// Issuer is the Keycloak realm URL, e.g. https://sso.example/realms/openhands.
	// It must be exactly the "iss" Keycloak puts in tokens.
	Issuer   string
	ClientID string
	// ClientSecret is empty for a public client (PKCE only).
	ClientSecret string
	// RedirectURL is the public URL of the callback handler registered in
	// Keycloak. Its path scopes the transaction cookie.
	RedirectURL string
	// Scopes defaults to openid, profile, email. "openid" is always requested.
	Scopes []string
	// SigningAlgs lists accepted ID token signature algorithms (asymmetric
	// only). Defaults to RS256, Keycloak's default.
	SigningAlgs []string

	// Sessions receives every verified login. Required.
	Sessions SessionCreator
	// Policy optionally vetoes a verified identity (tenant check).
	Policy Policy

	// DefaultReturnTo is where users go when no valid return_to was given. Defaults to "/".
	DefaultReturnTo string
	// TransactionTTL bounds the time between /login and /callback. Defaults to 10 minutes.
	TransactionTTL time.Duration
	// Login budgets per minute per replica. Zero selects the defaults.
	LoginStartsPerPeer int
	LoginStartsTotal   int
	// Store defaults to an in-memory store (single replica only).
	Store TransactionStore
	// AllowInsecureCookies drops the Secure attribute and the __Secure- prefix
	// of the transaction cookie. For plain http local development only.
	AllowInsecureCookies bool

	// HTTPClient is used for discovery, JWKS and the token endpoint. Defaults
	// to a client with a 10 second timeout.
	HTTPClient *http.Client
	// Now defaults to time.Now.
	Now    func() time.Time
	Logger *slog.Logger
}

var allowedAlgs = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}

func (c *Config) applyDefaults() {
	if len(c.Scopes) == 0 {
		c.Scopes = []string{"profile", "email"}
	}
	if !slices.Contains(c.Scopes, "openid") {
		c.Scopes = append([]string{"openid"}, c.Scopes...)
	}
	if len(c.SigningAlgs) == 0 {
		c.SigningAlgs = []string{"RS256"}
	}
	if c.DefaultReturnTo == "" {
		c.DefaultReturnTo = "/"
	}
	if c.TransactionTTL <= 0 {
		c.TransactionTTL = 10 * time.Minute
	}
	if c.LoginStartsPerPeer == 0 {
		c.LoginStartsPerPeer = DefaultLoginStartsPerPeer
	}
	if c.LoginStartsTotal == 0 {
		c.LoginStartsTotal = DefaultLoginStartsTotal
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Store == nil {
		c.Store = NewMemoryStore(c.Now, 10000)
	}
}

func (c *Config) validate() error {
	if c.LoginStartsPerPeer < 1 || c.LoginStartsTotal < c.LoginStartsPerPeer {
		return errors.New("oidc: login limits require 0 < per-peer <= total")
	}
	if c.ClientID == "" {
		return errors.New("oidc: ClientID is required")
	}
	if c.Sessions == nil {
		return errors.New("oidc: Sessions is required: a verified login must go somewhere")
	}
	if _, err := checkURL("Issuer", c.Issuer, false); err != nil {
		return err
	}
	ru, err := checkURL("RedirectURL", c.RedirectURL, false)
	if err != nil {
		return err
	}
	if c.AllowInsecureCookies && (ru.Scheme != "http" || !isLoopback(ru.Hostname())) {
		return errors.New("oidc: insecure cookies require a loopback HTTP callback")
	}
	if ru.Path == "" || ru.Path == "/" {
		return errors.New("oidc: RedirectURL must have a dedicated path")
	}
	if !isLocalPath(c.DefaultReturnTo) {
		return errors.New("oidc: DefaultReturnTo must be a local path")
	}
	for _, a := range c.SigningAlgs {
		if !slices.Contains(allowedAlgs, a) {
			return fmt.Errorf("oidc: signature algorithm %q is not allowed (asymmetric algorithms only)", a)
		}
	}
	return nil
}

// checkURL requires an absolute https URL; plain http is accepted for loopback
// hosts only (local development against a local Keycloak).
func checkURL(name, raw string, allowQuery bool) (*url.URL, error) {
	if raw == "" {
		return nil, fmt.Errorf("oidc: %s is required", name)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("oidc: %s is not an absolute URL", name)
	}
	if u.Fragment != "" || (!allowQuery && u.RawQuery != "") || u.User != nil {
		return nil, fmt.Errorf("oidc: %s must not carry credentials, query or fragment", name)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return nil, fmt.Errorf("oidc: %s must use https (http is only accepted for loopback)", name)
		}
	default:
		return nil, fmt.Errorf("oidc: %s must use https", name)
	}
	return u, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
