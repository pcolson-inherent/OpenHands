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
	// Metrics counts the refusals written, the refusals folded into a counter
	// and the writes that failed, apart from each other. Optional.
	Metrics audit.Metrics
	// DenialWindow is the window in which the repeated refusals of one account
	// for one action and reason in one group are written once and counted.
	// Default one hour (auditpg.DefaultDenialWindow).
	DenialWindow time.Duration
}

// AuditJournal is the Journal over the audit package: events are typed rows of
// audit_events, written by audit.Logger through audit/pgstore.
type AuditJournal struct {
	opt    audit.LoggerOptions
	window time.Duration
}

var _ Journal = (*AuditJournal)(nil)

// NewAuditJournal returns the journal to give to WithJournal or to
// Config.Journal. Giving it is the explicit activation: nothing writes the
// journal otherwise.
func NewAuditJournal(o AuditJournalOptions) *AuditJournal {
	j := &AuditJournal{opt: audit.LoggerOptions{Clock: o.Clock, Metrics: o.Metrics}, window: o.DenialWindow}
	if o.Logger != nil {
		j.opt.OnError = func(err error) {
			o.Logger.LogAttrs(context.Background(), slog.LevelError, "membership audit write failed",
				slog.String("sqlstate", sqlStateOf(err)))
		}
	}
	return j
}

// RecordAllowed implements Journal: it appends through tx, one row for every
// change, in the transaction of the change.
func (j *AuditJournal) RecordAllowed(ctx context.Context, tx DBTX, e JournalEntry) error {
	appender, err := auditpg.NewAppender(tx)
	if err != nil {
		return err
	}
	return j.record(ctx, appender, audit.OutcomeAllow, access.ReasonAllowed, e)
}

// RecordDenied implements Journal: it appends through db. The first refusal of
// an account for an action and a reason in a group, in a time window, is a row
// of the journal; the next ones of the window only raise its counter.
func (j *AuditJournal) RecordDenied(ctx context.Context, db DBTX, e JournalEntry) error {
	appender, err := auditpg.NewDenialAppender(db, auditpg.DenialOptions{Window: j.window, Metrics: j.opt.Metrics})
	if err != nil {
		return err
	}
	return j.record(ctx, appender, audit.OutcomeDeny, e.Reason, e)
}

func (j *AuditJournal) record(ctx context.Context, appender audit.Appender, outcome audit.Outcome, reason access.Reason, e JournalEntry) error {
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

// readyQuery is true when the journal table and the counters of the repeated
// refusals exist in public and the current role may write them: INSERT into
// audit_events, INSERT and UPDATE on the counters, which the upsert of a
// refusal needs, and SELECT on both, which it reads. has_table_privilege
// raises for a missing table, hence the guards. A privilege list would accept any one grant.
const readyQuery = `
SELECT CASE WHEN to_regclass('public.audit_events') IS NULL
              OR to_regclass('public.audit_denial_windows') IS NULL THEN false
            ELSE has_table_privilege(current_user, 'public.audit_events', 'SELECT')
             AND has_table_privilege(current_user, 'public.audit_events', 'INSERT')
             AND has_table_privilege(current_user, 'public.audit_denial_windows', 'SELECT')
             AND has_table_privilege(current_user, 'public.audit_denial_windows', 'INSERT')
             AND has_table_privilege(current_user, 'public.audit_denial_windows', 'UPDATE') END`

// Ready implements Journal: migrations 0027 and 0046 are applied and the role
// of db may write the journal and its counters.
func (j *AuditJournal) Ready(ctx context.Context, db DBTX) error {
	var ok bool
	if err := db.QueryRowContext(ctx, readyQuery).Scan(&ok); err != nil {
		return errors.New("memberships: the audit journal could not be checked")
	}
	if !ok {
		return errors.New("memberships: the audit journal is missing or not writable (migrations 0027 and 0046 applied, SELECT and INSERT on audit_events, SELECT, INSERT and UPDATE on audit_denial_windows granted?)")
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
