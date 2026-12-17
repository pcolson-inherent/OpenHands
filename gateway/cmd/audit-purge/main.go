// Command audit-purge deletes the audit events past the retention period.
//
// It is the periodic platform job that the gateway itself never runs: the API
// hides expired events at once, this command removes them. Schedule it from
// the platform (a Kubernetes CronJob, a systemd timer, ...), see
// gateway/README.md. One run purges once and exits.
//
// Configuration comes from the environment only:
//
//	GATEWAY_AUDIT_PURGE_DATABASE_URL  connection string of the purge role, a
//	                                  secret of its own: the role holds EXECUTE
//	                                  on audit_purge_before() and nothing else.
//	                                  It must not be the gateway's login.
//	GATEWAY_AUDIT_RETENTION_DAYS      the variable of the gateway: 30 to 3650
//	                                  whole days, 365 when unset.
//
// Exit codes: 0 purged, 1 the purge did not happen (database, clock or refusal),
// 2 invalid configuration. Migration 0028 makes the database refuse a cutoff
// younger than 30 days even if this command is bypassed.
//
// The cutoff is computed from the earlier of this host's clock and the clock
// of the database, so it can never be ahead of the clock the database checks
// its 30 day floor against. A host more than a minute away from the database
// clock purges nothing and fails.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/config"
)

const (
	envPurgeDSN = "GATEWAY_AUDIT_PURGE_DATABASE_URL"

	exitOK      = 0
	exitFailure = 1
	exitConfig  = 2

	// maxClockSkew is how far this host and the database may disagree.
	maxClockSkew = time.Minute
	// runTimeout bounds the whole run, connection included.
	runTimeout = 10 * time.Minute

	redacted = "[redacted]"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Getenv, os.Stderr, deps{now: time.Now, open: openPostgres}))
}

// store is what a run needs from the database.
type store interface {
	audit.Purger
	// DatabaseTime is the clock of the database.
	DatabaseTime(ctx context.Context) (time.Time, error)
	Close() error
}

// deps are the seams of a run; main fills them with the real clock and
// PostgreSQL.
type deps struct {
	now  func() time.Time
	open func(ctx context.Context, dsn string) (store, error)
}

type settings struct {
	dsn       string
	retention audit.Retention
}

// run purges once and returns the exit code. Everything is reported on stderr
// and nothing it prints contains the connection string.
func run(ctx context.Context, getenv func(string) string, stderr io.Writer, d deps) int {
	logger := slog.New(slog.NewTextHandler(stderr, nil))

	cfg, err := loadSettings(getenv)
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		return exitConfig
	}
	scrub := func(err error) string { return redact(err.Error(), cfg.dsn) }

	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	st, err := d.open(ctx, cfg.dsn)
	if err != nil {
		return fail(ctx, logger, "cannot connect to the database", scrub(err))
	}
	defer func() { _ = st.Close() }()

	now, err := coherentNow(ctx, st, d.now)
	if err != nil {
		return fail(ctx, logger, "cannot trust the clock", scrub(err))
	}

	deleted, err := audit.Purge(ctx, st, cfg.retention, now)
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return fail(ctx, logger, "audit purge failed", scrub(err))
	case errors.Is(err, audit.ErrInvalidRetention):
		return fail(ctx, logger, "the database refused the purge cutoff: it is younger than the minimum retention",
			"check GATEWAY_AUDIT_RETENTION_DAYS and the clock of this host")
	default:
		return fail(ctx, logger, "audit purge failed", scrub(err))
	}

	logger.Info("audit purge done",
		"deleted", deleted,
		"retention_days", int(cfg.retention.Period()/(24*time.Hour)),
		"cutoff", cfg.retention.Horizon(now).UTC().Format(time.RFC3339))
	return exitOK
}

// fail reports a failed run. A cancelled context means the process was asked
// to stop, which is not a fault of the database.
func fail(ctx context.Context, logger *slog.Logger, msg, detail string) int {
	if errors.Is(ctx.Err(), context.Canceled) {
		logger.Error("audit purge interrupted before it finished: nothing is half deleted, run it again")
		return exitFailure
	}
	logger.Error(msg, "detail", detail)
	return exitFailure
}

func loadSettings(getenv func(string) string) (settings, error) {
	var s settings
	s.dsn = strings.TrimSpace(getenv(envPurgeDSN))
	if s.dsn == "" {
		return s, fmt.Errorf("%s is required", envPurgeDSN)
	}
	// The purge role must not be the gateway's: the gateway holds INSERT and
	// SELECT, this job holds EXECUTE on the purge and nothing else.
	if strings.TrimSpace(getenv(config.EnvDatabaseURL)) == s.dsn {
		return s, fmt.Errorf("%s must be a different login from %s", envPurgeDSN, config.EnvDatabaseURL)
	}
	if _, err := pgx.ParseConfig(s.dsn); err != nil {
		// The parser's message can quote the string: say nothing about it.
		return s, fmt.Errorf("%s is not a valid PostgreSQL connection string", envPurgeDSN)
	}
	var err error
	if s.retention, err = audit.ParseRetentionDays(getenv(config.EnvAuditRetentionDays)); err != nil {
		return s, fmt.Errorf("%s: expected 30 to 3650 whole days", config.EnvAuditRetentionDays)
	}
	return s, nil
}

// coherentNow returns the instant the retention is counted from. It is the
// earlier of this host's clock and the database's, after checking that they
// agree within maxClockSkew: a cutoff ahead of the database clock is refused
// by its floor, and a host far off would purge on a false date.
func coherentNow(ctx context.Context, st store, now func() time.Time) (time.Time, error) {
	before := now()
	dbNow, err := st.DatabaseTime(ctx)
	if err != nil {
		return time.Time{}, fmt.Errorf("reading the database clock: %w", err)
	}
	after := now()
	if dbNow.Before(before.Add(-maxClockSkew)) || dbNow.After(after.Add(maxClockSkew)) {
		skew := dbNow.Sub(after).Round(time.Second)
		return time.Time{}, fmt.Errorf("the clock of this host and the clock of the database differ by %v, more than %v", skew, maxClockSkew)
	}
	if dbNow.Before(after) {
		return dbNow, nil
	}
	return after, nil
}

// redact removes the connection string and its password from a message.
func redact(msg, dsn string) string {
	msg = strings.ReplaceAll(msg, dsn, redacted)
	if cfg, err := pgx.ParseConfig(dsn); err == nil && len(cfg.Password) >= 4 {
		msg = strings.ReplaceAll(msg, cfg.Password, redacted)
	}
	return msg
}

// postgresStore is the real store: the audit store plus the clock query.
type postgresStore struct {
	*pgstore.Store
	db *sql.DB
}

func (p postgresStore) DatabaseTime(ctx context.Context) (time.Time, error) {
	var t time.Time
	err := p.db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&t)
	return t, err
}

func (p postgresStore) Close() error { return p.db.Close() }

func openPostgres(ctx context.Context, dsn string) (store, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid connection string")
	}
	if cfg.RuntimeParams["application_name"] == "" {
		cfg.RuntimeParams["application_name"] = "audit-purge"
	}
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	s, err := pgstore.New(db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return postgresStore{Store: s, db: db}, nil
}
