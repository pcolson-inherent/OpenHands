package memberships

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
)

// sessionAuthenticator turns the identity of the server-side session (#6) into
// the gateway account provisioned for it (#7).
type sessionAuthenticator struct {
	db       *sql.DB
	sessions httpapi.Authenticator
}

// NewSessionAuthenticator adapts the gateway's httpapi.Authenticator, typically
// the session Manager once its Middleware has run, to the Authenticator of this
// package. The session yields the OIDC pair (issuer, subject); the account is
// the users row whose external_references row carries exactly that pair
// (byte-for-byte: no trimming, no case folding, never an email).
//
//   - httpapi.ErrUnauthenticated, or a session identity that has no account
//     (provisioning at login creates it), is ErrUnauthenticated: no actor.
//   - any other failure of the session layer (httpapi.ErrUnavailable
//     included), an empty identity or a database failure is not a 401: the
//     handler answers 503 and nothing is attempted.
//
// Error texts never carry the issuer or the subject.
func NewSessionAuthenticator(db *sql.DB, sessions httpapi.Authenticator) (Authenticator, error) {
	if db == nil {
		return nil, errors.New("memberships: nil database")
	}
	if sessions == nil {
		return nil, errors.New("memberships: nil session authenticator")
	}
	return &sessionAuthenticator{db: db, sessions: sessions}, nil
}

// Authenticate implements Authenticator.
func (a *sessionAuthenticator) Authenticate(r *http.Request) (access.UserID, error) {
	id, err := a.sessions.Authenticate(r)
	switch {
	case errors.Is(err, httpapi.ErrUnauthenticated):
		return access.UserID{}, ErrUnauthenticated
	case err != nil:
		return access.UserID{}, unavailable(err)
	case id.Issuer == "" || id.Subject == "":
		return access.UserID{}, unavailable(errors.New("memberships: the session carries no identity"))
	}

	var raw string
	err = a.db.QueryRowContext(r.Context(),
		`SELECT user_id::text FROM external_references WHERE issuer = $1 AND subject = $2`,
		id.Issuer, id.Subject).Scan(&raw)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return access.UserID{}, ErrUnauthenticated
	case err != nil:
		return access.UserID{}, unavailable(err)
	}
	u, err := access.ParseUserID(raw)
	if err != nil {
		return access.UserID{}, unavailable(err)
	}
	return u, nil
}
