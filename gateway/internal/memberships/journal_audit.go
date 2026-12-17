package memberships

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	auditpg "github.com/pcolson-inherent/openhands/gateway/internal/audit/pgstore"
)

// This file, with its test, is the only code of the package that needs the
// audit journal (issue #27) and its migration 0027. The rest of the package
// builds and behaves without it.

// AuditJournalOptions tunes an AuditJournal. The zero value is production
// ready.
type AuditJournalOptions struct {
	// Logger receives one line when a journal write fails. It gets the
	// SQLSTATE class of the failure and nothing else: a driver message may
	// quote a row. Optional.
	Logger *slog.Logger
	// Clock is the server clock stamped on each event. Default time.Now.
	Clock func() time.Time
}

// AuditJournal is the Journal over the audit package: events are typed rows of
// audit_events, written by audit.Logger through audit/pgstore.
type AuditJournal struct{ opt audit.LoggerOptions }

var _ Journal = (*AuditJournal)(nil)

// NewAuditJournal returns the journal to give to WithJournal or to
// Config.Journal. Giving it is the explicit activation: nothing writes the
// journal otherwise.
func NewAuditJournal(o AuditJournalOptions) *AuditJournal {
	j := &AuditJournal{opt: audit.LoggerOptions{Clock: o.Clock}}
	if o.Logger != nil {
		j.opt.OnError = func(err error) {
			o.Logger.LogAttrs(context.Background(), slog.LevelError, "membership audit write failed",
				slog.String("sqlstate", sqlStateOf(err)))
		}
	}
	return j
}

// RecordAllowed implements Journal: it appends through tx.
func (j *AuditJournal) RecordAllowed(ctx context.Context, tx DBTX, e JournalEntry) error {
	return j.record(ctx, tx, audit.OutcomeAllow, access.ReasonAllowed, e)
}

// RecordDenied implements Journal: it appends through db.
func (j *AuditJournal) RecordDenied(ctx context.Context, db DBTX, e JournalEntry) error {
	return j.record(ctx, db, audit.OutcomeDeny, e.Reason, e)
}

func (j *AuditJournal) record(ctx context.Context, x DBTX, outcome audit.Outcome, reason access.Reason, e JournalEntry) error {
	appender, err := auditpg.NewAppender(x)
	if err != nil {
		return err
	}
	logger, err := audit.NewLogger(appender, j.opt)
	if err != nil {
		return err
	}
	corr, err := audit.ParseCorrelationID(e.Correlation)
	if err != nil {
		corr = audit.NewCorrelationID()
	}
	resource := audit.Resource{Type: audit.ResourceMembership, ID: e.Target.String()}
	if e.Target.String() == "" {
		resource = audit.Resource{Type: audit.ResourceTenant, ID: e.Tenant.String()}
	}
	_, err = logger.Record(ctx, audit.Entry{
		Correlation:  corr,
		Actor:        e.Actor,
		Tenant:       e.Tenant,
		Operation:    audit.Operation(e.Action),
		Outcome:      outcome,
		Reason:       reason,
		Resource:     resource,
		PreviousRole: e.PreviousRole,
		NewRole:      e.NewRole,
	})
	return err
}

// readyQuery is true when the journal table exists in public and the current
// role may insert into it. has_table_privilege raises for a missing table,
// hence the guard.
const readyQuery = `
SELECT CASE WHEN to_regclass('public.audit_events') IS NULL THEN false
            ELSE has_table_privilege(current_user, 'public.audit_events', 'INSERT') END`

// Ready implements Journal: migration 0027 is applied and the role of db may
// INSERT into audit_events.
func (j *AuditJournal) Ready(ctx context.Context, db DBTX) error {
	var ok bool
	if err := db.QueryRowContext(ctx, readyQuery).Scan(&ok); err != nil {
		return errors.New("memberships: the audit journal could not be checked")
	}
	if !ok {
		return errors.New("memberships: the audit journal is missing or not writable (migration 0027 applied, INSERT granted?)")
	}
	return nil
}

// sqlStateOf returns the SQLSTATE of a driver error, or "none".
func sqlStateOf(err error) string {
	var s interface{ SQLState() string }
	if errors.As(err, &s) {
		return s.SQLState()
	}
	return "none"
}
