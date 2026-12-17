package memberships

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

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
	// Journal activates the trace of the membership mutations and refusals
	// (issue #27, see Journal and NewAuditJournal). Optional: nil leaves the
	// handler exactly as it is without it, and migration 0027 is not needed.
	// When set, the journal must be ready on DB (migration 0027 applied,
	// INSERT granted) or the constructor fails: a mount that was asked to
	// trace never starts without being able to.
	Journal Journal
	// GroupSync honours the synchronized memberships of migration 0011 (issue
	// #11). False (the default) is the behaviour of issue #10: only the manual
	// memberships exist and migration 0011 is not needed. True: the effective
	// roles (strongest of manual and active synchronized) decide what an actor
	// may do and see, and an active synchronized membership is protected from
	// any manual change, removal, transfer and elevation (ErrSyncedMembership).
	// The constructor then fails unless migration 0011 is applied and readable
	// on DB. Serializing the reconciliation of the grants with these
	// operations is the job of the tenant row lock, which both sides take.
	GroupSync bool
}

// journalReadyTimeout bounds the readiness check of an enabled journal.
const journalReadyTimeout = 10 * time.Second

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
	var opts []ServiceOption
	if cfg.Journal != nil {
		ctx, cancel := context.WithTimeout(context.Background(), journalReadyTimeout)
		defer cancel()
		if err := cfg.Journal.Ready(ctx, cfg.DB); err != nil {
			return nil, fmt.Errorf("memberships: the journal is enabled but not ready: %w", err)
		}
		opts = append(opts, WithJournal(cfg.Journal))
	}
	if cfg.GroupSync {
		ctx, cancel := context.WithTimeout(context.Background(), journalReadyTimeout)
		defer cancel()
		if err := CheckGroupSync(ctx, cfg.DB); err != nil {
			return nil, err
		}
		opts = append(opts, WithGroupSync())
	}
	svc, err := NewService(cfg.DB, PostgresArchiveGuard(), cfg.Policy, opts...)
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
