package httpaudit

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
)

var (
	errUnauthenticated = errors.New("httpaudit: unauthenticated")
	errIdentity        = errors.New("httpaudit: identity unavailable")
)

// account resolves the server-side session to the gateway account: the users
// row whose external_references row carries exactly the session's (issuer,
// subject), compared byte for byte. Nothing the client sends is read as an
// identity.
//
// No session, or a session whose identity has no account, is
// errUnauthenticated. Any other failure (session layer, empty identity,
// database) is errIdentity: the handler answers 503 and attempts nothing.
func account(r *http.Request, sessions httpapi.Authenticator, db *sql.DB) (access.UserID, error) {
	id, err := sessions.Authenticate(r)
	switch {
	case errors.Is(err, httpapi.ErrUnauthenticated):
		return access.UserID{}, errUnauthenticated
	case err != nil, id.Issuer == "", id.Subject == "":
		return access.UserID{}, errIdentity
	}
	var raw string
	err = db.QueryRowContext(r.Context(),
		`SELECT user_id::text FROM external_references WHERE issuer = $1 AND subject = $2`,
		id.Issuer, id.Subject).Scan(&raw)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return access.UserID{}, errUnauthenticated
	case err != nil:
		return access.UserID{}, errIdentity
	}
	u, err := access.ParseUserID(raw)
	if err != nil {
		return access.UserID{}, errIdentity
	}
	return u, nil
}
