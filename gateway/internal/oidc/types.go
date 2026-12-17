package oidc

import (
	"context"
	"net/http"
	"time"
)

// Identity is what the gateway learns about the user from a verified ID token.
// It contains no token. Claims holds every claim of the verified ID token so
// that later stages (tenant mapping, #6 sessions) can read provider specific
// claims without this package knowing about them.
type Identity struct {
	Issuer            string
	Subject           string
	Email             string
	EmailVerified     bool
	Name              string
	PreferredUsername string
	// Groups is the Keycloak "groups" claim (group mapper).
	Groups []string
	// RealmRoles is Keycloak's realm_access.roles.
	RealmRoles []string
	// SessionID is the provider session ("sid"), useful for back-channel logout.
	SessionID string
	AuthTime  time.Time
	// ExpiresAt is the expiry of the ID token, not of the gateway session.
	ExpiresAt time.Time
	Claims    map[string]any
}

// TokenSet holds the tokens obtained from the token endpoint. They are secrets
// that must stay on the server: store them behind the opaque session id and
// never serialise them to the browser, to logs or to the agent runtime.
type TokenSet struct {
	AccessToken  string
	RefreshToken string
	// IDToken is the raw JWT, kept for RP-initiated logout (id_token_hint).
	IDToken string
	// Expiry is the access token expiry (zero if the provider did not say).
	Expiry time.Time
	Scope  string
}

// Login is the outcome of a successful and fully verified OIDC login.
type Login struct {
	Identity Identity
	Tokens   TokenSet
	// ReturnTo is a local path (already sanitised) the user asked for.
	ReturnTo string
}

// SessionCreator is the seam to the future session layer (#6). It is called
// only after state, PKCE, signature, issuer, audience, expiry, nonce and the
// optional Policy have all passed, and it is the only place tokens are ever
// handed to.
//
// Implementations create the server side session, attach an opaque session id
// cookie to w (headers only: do not write the body or the status line, the
// callback redirects afterwards) and return nil. Any error aborts the login:
// the user gets a 503 for ErrSessionCapacity or a 500 otherwise, without redirect.
type SessionCreator interface {
	CreateSession(ctx context.Context, w http.ResponseWriter, r *http.Request, login Login) error
}

// SessionCreatorFunc adapts a function to SessionCreator.
type SessionCreatorFunc func(ctx context.Context, w http.ResponseWriter, r *http.Request, login Login) error

// CreateSession implements SessionCreator.
func (f SessionCreatorFunc) CreateSession(ctx context.Context, w http.ResponseWriter, r *http.Request, l Login) error {
	return f(ctx, w, r, l)
}

// Policy is an optional authorisation hook run on a verified identity before
// any session is created (for instance: user belongs to an authorised tenant).
// Returning an error refuses the login with 403 and creates no session. The
// error text is logged but never shown to the browser.
type Policy func(ctx context.Context, id Identity) error
