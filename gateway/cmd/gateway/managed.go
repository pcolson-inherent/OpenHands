package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/httpaudit"
	"github.com/pcolson-inherent/openhands/gateway/internal/config"
	"github.com/pcolson-inherent/openhands/gateway/internal/groups"
	grouppg "github.com/pcolson-inherent/openhands/gateway/internal/groups/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/memberships"
	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	provisionpg "github.com/pcolson-inherent/openhands/gateway/internal/provision/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/session"
	sessionpg "github.com/pcolson-inherent/openhands/gateway/internal/session/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/spaces"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenantscope"
)

const (
	// startupTimeout bounds the connection and the schema check at start.
	startupTimeout = 15 * time.Second
	// healthTimeout bounds one readiness probe of the database.
	healthTimeout = 2 * time.Second
	// purgeTimeout bounds one cleanup of expired login transactions.
	purgeTimeout = 30 * time.Second

	defaultTransactionPurgeInterval = time.Minute
	// auditCountersInterval is how often changed journal counters are logged.
	auditCountersInterval = time.Minute
)

// Required columns from migrations 0001 through 0003. Later migrations may
// add columns. Compare PostgreSQL types as well as names before listening.
var requiredSchema = []struct{ table, columns string }{
	{"users", "id:uuid"},
	{"external_references", "user_id:uuid issuer:text subject:text"},
	{"tenants", "id:uuid kind:text personal_owner_user_id:uuid lock_version:int8"},
	{"memberships", "tenant_id:uuid user_id:uuid role:text created_at:timestamptz"},
	{"web_sessions", "id:text issuer:text subject:text email:text email_verified:bool display_name:text preferred_username:text groups:jsonb realm_roles:jsonb provider_session_id:text auth_time:timestamptz sealed_tokens:bytea created_at:timestamptz rotated_at:timestamptz last_seen_at:timestamptz expires_at:timestamptz"},
	{"web_session_keys", "key:text session_id:text slot:int2 valid_until:timestamptz"},
	{"oidc_login_transactions", "key:text sealed:bytea expires_at:timestamptz created_at:timestamptz"},
}

// managedStack is the browser authentication wired to PostgreSQL. It is built
// before the listener opens and owns the database pool.
type managedStack struct {
	tenants *tenantscope.Scoper
	catalog httpapi.Catalog
	logger  *slog.Logger
	pool    *pgxpool.Pool
	db      *sql.DB

	groups       *groups.Handler
	auditLog     http.Handler
	auditCounts  audit.Counters
	auditLogged  audit.CounterSnapshot
	spaces       http.Handler
	members      http.Handler
	sessions     *session.Manager
	auth         *oidc.Authenticator
	transactions *sessionpg.TransactionStore

	purgeEvery time.Duration
	closeOnce  sync.Once
}

// wireManaged connects to PostgreSQL, checks that the schema is applied (it
// never migrates) and builds the shared stores, the provisioning session
// creator, the session manager and the OIDC authenticator. The provisioner sits
// in front of the session manager, so no session exists for an account that
// could not be provisioned.
func wireManaged(ctx context.Context, cfg config.Auth, logger *slog.Logger, ov overrides) (*managedStack, error) {
	// ParseConfig and the driver errors may quote the DSN: keep only a static
	// message for a parse failure.
	pcfg, err := pgxpool.ParseConfig(cfg.DatabaseURL.Reveal())
	if err != nil {
		return nil, errors.New(config.EnvDatabaseURL + ": is not a valid PostgreSQL connection string")
	}
	pcfg.MaxConns = int32(cfg.DBMaxConns)

	startCtx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(startCtx, pcfg)
	if err != nil {
		return nil, errors.New("database pool failed")
	}
	m := &managedStack{logger: logger, pool: pool, db: stdlib.OpenDBFromPool(pool), purgeEvery: defaultTransactionPurgeInterval}
	if ov.transactionPurgeInterval > 0 {
		m.purgeEvery = ov.transactionPurgeInterval
	}
	ok := false
	defer func() {
		if !ok {
			m.close()
		}
	}()

	if err := m.db.PingContext(startCtx); err != nil {
		return nil, errors.New("database is unreachable")
	}
	if err := requireSchema(startCtx, m.db, cfg.Policy); err != nil {
		return nil, err
	}

	key := []byte(cfg.SessionKey.Reveal())
	cursorMAC := hmac.New(sha256.New, key)
	cursorMAC.Write([]byte("gateway/tenant-cursor/v1"))
	m.tenants, err = tenantscope.New(tenantscope.Config{GroupSync: cfg.GroupMappings != nil, DB: m.db, Policy: cfg.Policy, Archive: tenantscope.GroupArchive, CursorKey: cursorMAC.Sum(nil)})
	if err != nil {
		return nil, err
	}
	// Until the real adapter is connected, run the tenant checks but grant no kagent access.
	m.catalog, err = m.tenants.Catalog(httpapi.Unwired{}, tenantscope.KagentSourceFunc(func(context.Context, httpapi.Identity, tenant.ID) (access.Kagent, error) {
		return access.Kagent{}, httpapi.ErrUnavailable
	}))
	if err != nil {
		return nil, err
	}
	m.transactions, err = sessionpg.NewTransactionStore(m.db, sessionpg.TransactionOptions{
		Key: key, MaxTransactions: cfg.MaxLoginTransactions,
	})
	if err != nil {
		return nil, fmt.Errorf("login transaction store: %w", err)
	}
	sessionStore, err := sessionpg.NewSessionStore(m.db, sessionpg.SessionOptions{MaxSessions: cfg.MaxSessions})
	if err != nil {
		return nil, fmt.Errorf("session store: %w", err)
	}

	sessionCfg := session.Config{
		Store:          sessionStore,
		TokenKey:       key,
		AllowedOrigins: []string{cfg.PublicOrigin},
		Logger:         logger,
	}
	if ov.tuneSession != nil {
		ov.tuneSession(&sessionCfg)
	}
	if m.sessions, err = session.New(sessionCfg); err != nil {
		return nil, err
	}

	if cfg.Policy != provision.PolicyPersonal {
		var opts []grouppg.Option
		if cfg.GroupMappings != nil {
			opts = append(opts, grouppg.WithEffectiveMemberships())
		}
		store, err := grouppg.New(m.db, opts...)
		if err != nil {
			return nil, err
		}
		service, err := groups.NewService(store, cfg.GroupCreators, groups.Options{})
		if err != nil {
			return nil, err
		}
		auth := groups.AuthenticatorFunc(func(r *http.Request) (groups.Identity, error) {
			id, err := m.sessions.Authenticate(r)
			if errors.Is(err, httpapi.ErrUnauthenticated) {
				return groups.Identity{}, groups.ErrUnauthenticated
			}
			if err != nil {
				return groups.Identity{}, groups.ErrUnavailable
			}
			return groups.Identity{Issuer: id.Issuer, Subject: id.Subject}, nil
		})
		m.groups, err = groups.NewHandler(groups.HandlerDeps{Service: service, Authenticator: auth, Logger: logger})
		if err != nil {
			return nil, err
		}
	}
	m.spaces, err = spaces.New(spaces.Config{GroupSync: cfg.GroupMappings != nil, Authenticator: m.sessions, DB: m.db, Policy: cfg.Policy, GroupCreators: cfg.GroupCreators})
	if err != nil {
		return nil, err
	}
	retention, err := audit.NewRetention(cfg.AuditRetention.Period())
	if err != nil {
		return nil, err
	}
	auditMAC := hmac.New(sha256.New, key)
	auditMAC.Write([]byte("gateway/audit-cursor/v1"))
	m.auditLog, err = httpaudit.NewPostgres(httpaudit.Config{
		DB: m.db, Sessions: m.sessions, Policy: cfg.Policy, GroupSync: cfg.GroupMappings != nil,
		Retention: retention, CursorKey: auditMAC.Sum(nil), Logger: m.logger, Metrics: &m.auditCounts,
	})
	if err != nil {
		return nil, err
	}
	// Both routes use m.db. The membership constructor checks the journal
	// and counter grants before either handler is served. Personal-only
	// deployments deny group audit access and need no audit tables.
	var journal memberships.Journal
	if cfg.Policy != provision.PolicyPersonal {
		journal = memberships.NewAuditJournal(memberships.AuditJournalOptions{Logger: m.logger, Metrics: &m.auditCounts})
	}
	m.members, err = memberships.NewPostgresHandler(memberships.Config{
		GroupSync: cfg.GroupMappings != nil,
		Journal:   journal,
		DB:        m.db, Sessions: m.sessions, Policy: cfg.Policy, Logger: m.logger,
	})
	if err != nil {
		return nil, fmt.Errorf("membership handler: %w", err)
	}

	accounts, err := provisionpg.New(m.db)
	if err != nil {
		return nil, fmt.Errorf("account store: %w", err)
	}
	provisioner, err := provision.New(accounts, cfg.Policy)
	if err != nil {
		return nil, err
	}
	next, err := withGroupSync(startCtx, m.db, cfg.GroupMappings, m.sessions)
	if err != nil {
		return nil, err
	}
	creator, err := provision.NewSessionCreator(provisioner, next)
	if err != nil {
		return nil, err
	}

	m.auth, err = oidc.New(oidc.Config{
		Issuer:             cfg.IssuerURL,
		ClientID:           cfg.ClientID,
		ClientSecret:       cfg.ClientSecret.Reveal(),
		RedirectURL:        cfg.RedirectURL,
		Sessions:           creator,
		Store:              m.transactions,
		LoginStartsPerPeer: cfg.LoginStartsPerPeer,
		LoginStartsTotal:   cfg.LoginStartsTotal,
		HTTPClient:         ov.httpClient,
		Logger:             logger,
	})
	if err != nil {
		return nil, err
	}
	ok = true
	return m, nil
}

// requireSchema checks the catalog without issuing writes or migrations.
func requireSchema(ctx context.Context, db *sql.DB, policy provision.Policy) error {
	const compatible = `
		SELECT NOT EXISTS (
			SELECT 1 FROM unnest(string_to_array($2::text, ' ')) AS expected(spec)
			WHERE NOT EXISTS (
				SELECT 1 FROM pg_catalog.pg_attribute a
				JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
				WHERE c.oid = to_regclass($1) AND c.relkind IN ('r','p')
				  AND NOT a.attisdropped AND a.attname = split_part(spec, ':', 1)
				  AND a.atttypid = to_regtype('pg_catalog.' || split_part(spec, ':', 2))
				  AND a.atttypmod = -1
			)
		)`
	for _, required := range requiredSchema {
		if required.table == "tenants" && policy != provision.PolicyPersonal {
			required.columns += " name:text updated_at:timestamptz archived_at:timestamptz"
		}
		var ok bool
		if err := db.QueryRowContext(ctx, compatible, required.table, required.columns).Scan(&ok); err != nil {
			return errors.New("database schema check failed")
		}
		if !ok {
			return fmt.Errorf("missing or incompatible table %s, check migrations 0001, 0002 and 0003", required.table)
		}
	}
	if policy != provision.PolicyPersonal {
		const canLock = `SELECT has_column_privilege('tenants', 'lock_version', 'UPDATE')`
		var ok bool
		if err := db.QueryRowContext(ctx, canLock).Scan(&ok); err != nil || !ok {
			return errors.New("group locking requires UPDATE on tenants.lock_version")
		}
		// tgtype 29 = row-level AFTER INSERT (4), DELETE (8) and UPDATE (16), plus ROW (1).
		const guard = `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger
        WHERE tgrelid = 'memberships'::regclass
          AND tgname = 'memberships_membership_invariant'
          AND tgenabled IN ('O','A') AND tgtype = 29
          AND tgdeferrable AND tginitdeferred AND tgqual IS NULL AND tgattr = ''::int2vector
          AND tgfoid = 'enforce_tenant_membership_invariants()'::regprocedure)`
		if err := db.QueryRowContext(ctx, guard).Scan(&ok); err != nil || !ok {
			return errors.New("group locking requires the membership invariant trigger")
		}
	}
	return nil
}

// mount puts the browser routes (/auth/login, /auth/callback, /auth/session,
// /auth/logout) and the session middleware around the gateway handler.
func (m *managedStack) mount(gateway http.Handler) http.Handler {
	mux := http.NewServeMux()
	if m.groups != nil {
		m.groups.Register(mux)
	}
	mux.Handle(spaces.Pattern, m.spaces)
	mux.Handle(httpaudit.Pattern, m.auditLog)
	for _, pattern := range memberships.Patterns() {
		mux.Handle(pattern, m.members)
	}
	mux.Handle("/", gateway)
	return m.sessions.Handler(m.auth, mux)
}

// Check is the readiness check of the identity dependency: PostgreSQL
// holds the sessions, the login transactions and the accounts.
func (m *managedStack) Check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	return m.db.PingContext(ctx)
}

// startBackground runs the session sweeper and purger, the login transaction
// purge and the audit counter report until ctx is done. Add to wg is done here
// so the caller can wait for the loops before the pool closes.
func (m *managedStack) startBackground(ctx context.Context, wg *sync.WaitGroup) {
	wg.Add(3)
	go func() {
		defer wg.Done()
		m.reportAuditCounters(ctx, auditCountersInterval)
	}()
	go func() {
		defer wg.Done()
		m.sessions.Run(ctx)
	}()
	go func() {
		defer wg.Done()
		m.purgeTransactions(ctx)
	}()
}

// reportAuditCounters logs the audit journal counters whenever they changed,
// and once more when ctx ends. The four numbers are cumulative since start and
// never carry an account, a tenant or an entry. A write failure is a journal
// outage; a folded refusal is the journal limiting a burst on purpose.
func (m *managedStack) reportAuditCounters(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			m.logAuditCounters()
			return
		case <-tick.C:
			m.logAuditCounters()
		}
	}
}

func (m *managedStack) logAuditCounters() {
	cur := m.auditCounts.Snapshot()
	if cur == m.auditLogged {
		return
	}
	m.auditLogged = cur
	level := slog.LevelInfo
	if cur.WriteFailuresAllow+cur.WriteFailuresDeny > 0 {
		level = slog.LevelWarn
	}
	m.logger.LogAttrs(context.Background(), level, "audit journal counters",
		slog.Uint64("denials_recorded", cur.DenialsRecorded),
		slog.Uint64("denials_aggregated", cur.DenialsAggregated),
		slog.Uint64("write_failures_allow", cur.WriteFailuresAllow),
		slog.Uint64("write_failures_deny", cur.WriteFailuresDeny))
}

func (m *managedStack) purgeTransactions(ctx context.Context) {
	tick := time.NewTicker(m.purgeEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			pctx, cancel := context.WithTimeout(ctx, purgeTimeout)
			if _, err := m.transactions.PurgeExpired(pctx); err != nil && ctx.Err() == nil {
				m.logger.Error("login transaction purge failed", "error", err)
			}
			cancel()
		}
	}
}

// close releases the database. It is safe to call more than once.
func (m *managedStack) close() {
	m.closeOnce.Do(func() {
		_ = m.db.Close()
		m.pool.Close()
	})
}
