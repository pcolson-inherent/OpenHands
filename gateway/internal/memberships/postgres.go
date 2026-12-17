package memberships

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"

	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
)

// Config is what the orchestrator provides to mount the membership routes on
// the real PostgreSQL schema. Every field except Logger is required.
type Config struct {
	// DB is the gateway pool, with migrations 0001 (identity and tenancy) and
	// 0002 (groups, archived_at) applied. It is shared with the other stores.
	DB *sql.DB
	// Sessions is the server-side session layer (the session Manager, as an
	// httpapi.Authenticator). Its Middleware must wrap the returned handler:
	// it enforces the Origin and CSRF checks of mutations and resolves the
	// session that Authenticate then reads.
	Sessions httpapi.Authenticator
	// Policy is the account policy the provisioner runs with
	// (GATEWAY_ACCOUNT_POLICY). "personal" closes every route (403 after
	// authentication); "groups" and "both" open them.
	Policy provision.Policy
	// Logger receives one line per request outcome. Optional.
	Logger *slog.Logger
}

// NewPostgresHandler builds the membership API for the managed gateway: the
// session identity (issuer, subject) is resolved to the account in
// external_references, the group state is read from tenants.archived_at under
// the tenant row lock, and every change runs in one PostgreSQL transaction.
//
// It is a constructor only: nothing is mounted. The returned handler serves
// the routes of Patterns and answers 404 elsewhere, so the caller registers it
// for those patterns without touching the other routes of /v1/tenants/....
// Configuration errors are returned at construction and no handler is built.
func NewPostgresHandler(cfg Config) (http.Handler, error) {
	if cfg.DB == nil {
		return nil, errors.New("memberships: nil database")
	}
	if cfg.Sessions == nil {
		return nil, errors.New("memberships: nil session authenticator")
	}
	svc, err := NewService(cfg.DB, PostgresArchiveGuard(), cfg.Policy)
	if err != nil {
		return nil, err
	}
	auth, err := NewSessionAuthenticator(cfg.DB, cfg.Sessions)
	if err != nil {
		return nil, err
	}
	return NewHandler(svc, auth, cfg.Logger)
}

// Patterns are the net/http ServeMux patterns (method-less, Go 1.22 wildcard
// syntax) the handler serves. Register the handler of NewPostgresHandler on
// each one; the handler itself answers 405 with Allow for an unsupported method.
func Patterns() []string {
	out := make([]string, len(routes))
	for i, r := range routes {
		out[i] = r.pattern
	}
	return out
}
