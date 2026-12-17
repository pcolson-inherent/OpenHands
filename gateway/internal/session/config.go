package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
)

// Config configures a Manager.
type Config struct {
	// Store keeps the sessions. Required: there is no implicit default, so a
	// multi-replica deployment cannot end up with per-process sessions by
	// accident. Use NewMemoryStore for tests and single replica setups.
	Store Store
	// TokenKey is at least 32 bytes of secret key material, identical on every
	// replica. It seals the OIDC tokens stored in Store and derives the CSRF
	// tokens. Changing it invalidates stored tokens and CSRF tokens.
	TokenKey []byte
	// AllowedOrigins are the browser origins (scheme://host[:port]) allowed to
	// call the gateway with a session: mutations and streams from any other
	// origin are refused. Required.
	AllowedOrigins []string

	// IdleTTL ends a session that was not used for this long. Default 30m.
	IdleTTL time.Duration
	// AbsoluteTTL ends a session this long after login whatever its activity.
	// Default 8h.
	AbsoluteTTL time.Duration
	// RotateAfter is the age of a cookie value after which the next request
	// replaces it. Default 15m.
	RotateAfter time.Duration
	// RotationGrace is how long the replaced cookie value is still accepted, for
	// requests sent before the browser received the new one. Default 10s.
	RotationGrace time.Duration
	// TouchInterval limits how often activity is written to the store. Idle
	// expiry is measured from the last write, so a session can end up to
	// TouchInterval earlier than IdleTTL, never later. Default 1m.
	TouchInterval time.Duration
	// SweepInterval is how often Run re-validates open flows. Default 5s.
	SweepInterval time.Duration
	// PurgeInterval is how often Run deletes dead sessions. Default 1m.
	PurgeInterval time.Duration

	// ProviderLogout, when set, is called on logout with the session's tokens
	// to end the provider (Keycloak) session: for example to revoke the refresh
	// token or to build the RP-initiated logout URL. A non empty URL is
	// returned to the browser as {"redirect": url}. The gateway session is
	// already revoked when it runs and an error here never undoes that.
	ProviderLogout func(ctx context.Context, tokens oidc.TokenSet) (redirectURL string, err error)

	// AllowInsecureCookies drops the Secure attribute and the __Host- prefix.
	// For plain http local development only.
	AllowInsecureCookies bool

	// Now defaults to time.Now.
	Now    func() time.Time
	Logger *slog.Logger
}

func (c *Config) applyDefaults() {
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&c.IdleTTL, 30*time.Minute)
	def(&c.AbsoluteTTL, 8*time.Hour)
	def(&c.RotateAfter, 15*time.Minute)
	def(&c.RotationGrace, 10*time.Second)
	def(&c.TouchInterval, time.Minute)
	def(&c.SweepInterval, 5*time.Second)
	def(&c.PurgeInterval, time.Minute)
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

func (c *Config) validate() (map[string]struct{}, error) {
	if c.Store == nil {
		return nil, errors.New("session: Store is required")
	}
	if len(c.TokenKey) < 32 {
		return nil, errors.New("session: TokenKey must be at least 32 bytes")
	}
	for name, d := range map[string]time.Duration{
		"IdleTTL": c.IdleTTL, "AbsoluteTTL": c.AbsoluteTTL, "RotateAfter": c.RotateAfter,
		"RotationGrace": c.RotationGrace, "TouchInterval": c.TouchInterval,
		"SweepInterval": c.SweepInterval, "PurgeInterval": c.PurgeInterval,
	} {
		if d <= 0 {
			return nil, fmt.Errorf("session: %s must be positive", name)
		}
	}
	switch {
	case c.IdleTTL > c.AbsoluteTTL:
		return nil, errors.New("session: IdleTTL must not exceed AbsoluteTTL")
	case c.RotateAfter > c.AbsoluteTTL:
		return nil, errors.New("session: RotateAfter must not exceed AbsoluteTTL")
	case c.RotationGrace >= c.RotateAfter:
		return nil, errors.New("session: RotationGrace must be shorter than RotateAfter")
	case c.TouchInterval > c.IdleTTL/2:
		return nil, errors.New("session: TouchInterval must be at most half of IdleTTL")
	}
	if len(c.AllowedOrigins) == 0 {
		return nil, errors.New("session: AllowedOrigins is required")
	}
	origins := make(map[string]struct{}, len(c.AllowedOrigins))
	for _, o := range c.AllowedOrigins {
		n, ok := normalizeOrigin(o)
		if !ok {
			return nil, fmt.Errorf("session: AllowedOrigins entry %q is not a scheme://host[:port] origin", o)
		}
		if strings.HasPrefix(n, "http://") && !isLoopback(n) {
			return nil, fmt.Errorf("session: AllowedOrigins entry %q must be https (plain http is for loopback only)", o)
		}
		origins[n] = struct{}{}
	}
	return origins, nil
}

// normalizeOrigin returns the canonical form of an origin: lower case scheme
// and host, default port removed. It rejects anything that is not exactly an
// origin, which includes the opaque "null" origin and wildcards.
func normalizeOrigin(s string) (string, bool) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" ||
		strings.ContainsAny(s, "*") || strings.HasSuffix(s, "/") {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	out := u.Scheme + "://" + host
	if port != "" {
		out += ":" + port
	}
	return out, true
}

func isLoopback(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}
