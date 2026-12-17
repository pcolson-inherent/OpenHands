package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
)

// RowExecer is what DenialAppender needs: *sql.DB, *sql.Tx and *sql.Conn all
// provide it.
type RowExecer interface {
	Execer
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Bounds of the aggregation window.
const (
	// DefaultDenialWindow is the window of a DenialAppender with no Window.
	DefaultDenialWindow = time.Hour
	// MinDenialWindow and MaxDenialWindow bound DenialOptions.Window.
	MinDenialWindow = time.Minute
	MaxDenialWindow = 24 * time.Hour
)

// DenialOptions tunes a DenialAppender. The zero value is production ready.
type DenialOptions struct {
	// Window is the length of the fixed time windows, aligned on the Unix epoch
	// so that every replica cuts them at the same instants. In one window a
	// tenant, an account, an operation and a reason write at most one event,
	// however many refusals there are. Default DefaultDenialWindow.
	Window time.Duration
	// Metrics receives DenialRecorded and DenialAggregated. Failed writes are
	// the Logger's to count. Optional.
	Metrics audit.Metrics
}

// DenialAppender is an audit.Appender that bounds the volume of refusals.
//
// An allowed event is written exactly as Appender does, one row, in the
// caller's transaction when x is a *sql.Tx. A refusal is written once per
// (tenant, account, operation, reason, window): the first one is a normal,
// immutable audit_events row, and each repeat of the window only raises the
// counter of audit_denial_windows (migration 0046) that points at it. The
// decision is made by one SQL statement on the primary key of the counter, so
// concurrent refusals, from one process or from several replicas, produce one
// event and an exact count: there is no read followed by a write.
//
// The key holds the tenant AND the account: the refusals of an account neither
// hide nor consume those of another account, or of the same account in another
// tenant. What the key leaves out (the target of the operation, the roles, the
// correlation id) is kept on the first event only. The counter stores no
// field of an entry other than the key and the id of the first event.
//
// Append returns nil for a counted refusal: it is accounted for, durably. A
// failure (storage unavailable, counter table missing or not writable) is an
// error like any other, so the Logger fails closed and counts it as a failed
// write, which is not the same thing as a counted refusal.
type DenialAppender struct {
	x      RowExecer
	window time.Duration
	m      audit.Metrics
}

var _ audit.Appender = (*DenialAppender)(nil)

// NewDenialAppender returns a DenialAppender writing through x.
func NewDenialAppender(x RowExecer, o DenialOptions) (*DenialAppender, error) {
	if x == nil {
		return nil, errors.New("pgstore: nil executor")
	}
	if o.Window == 0 {
		o.Window = DefaultDenialWindow
	}
	if o.Window < MinDenialWindow || o.Window > MaxDenialWindow {
		return nil, fmt.Errorf("pgstore: the denial window must be between %s and %s", MinDenialWindow, MaxDenialWindow)
	}
	return &DenialAppender{x: x, window: o.Window, m: o.Metrics}, nil
}

// Window returns the length of the aggregation window.
func (a *DenialAppender) Window() time.Duration { return a.window }

// denialStatement is the whole decision, in one statement. The counter row is
// inserted or incremented first (its primary key serializes concurrent callers
// on the same key); the event is inserted only for the call that created the
// counter, in the same statement, so a counter never exists without its first
// event. $1 to $12 are the columns of insertEvent and $13 the window start.
//
// The first INSERT is guarded against an event id that is already stored: such
// a call changes nothing and reports a duplicate, as Appender does.
const denialStatement = `
WITH bump AS (
    INSERT INTO audit_denial_windows AS w
        (tenant_id, actor_id, operation, reason, window_start, first_event_id, first_seen_at, last_seen_at, occurrences)
    SELECT $3::uuid, $4::uuid, $6, $8, $13::timestamptz, $1::uuid, $2::timestamptz, $2::timestamptz, 1
    WHERE NOT EXISTS (SELECT 1 FROM audit_events WHERE id = $1::uuid)
    ON CONFLICT (tenant_id, actor_id, operation, reason, window_start) DO UPDATE
        SET occurrences = w.occurrences + 1,
            last_seen_at = GREATEST(w.last_seen_at, EXCLUDED.last_seen_at)
    RETURNING w.occurrences
), ev AS (
    INSERT INTO audit_events
        (id, occurred_at, tenant_id, actor_id, correlation_id, operation, outcome, reason,
         resource_type, resource_id, previous_role, new_role)
    SELECT $1::uuid, $2::timestamptz, $3::uuid, $4::uuid, $5, $6, $7, $8, $9, $10::uuid, $11, $12
    FROM bump WHERE bump.occurrences = 1
    ON CONFLICT (id) DO NOTHING
    RETURNING 1
)
SELECT (SELECT occurrences FROM bump), EXISTS (SELECT 1 FROM ev)`

// Append implements audit.Appender.
func (a *DenialAppender) Append(ctx context.Context, e audit.Event) error {
	if e.Outcome != audit.OutcomeDeny {
		return appendEvent(ctx, a.x, e)
	}
	if err := check(e); err != nil {
		return err
	}
	at := e.Time.UTC().Truncate(time.Microsecond)
	var occurrences sql.NullInt64
	var stored bool
	err := a.x.QueryRowContext(ctx, denialStatement,
		e.ID, at, e.Tenant.String(), e.Actor.String(), e.Correlation.String(),
		string(e.Operation), string(e.Outcome), string(e.Reason), string(e.Resource.Type),
		nullable(e.Resource.ID), nullable(e.PreviousRole), nullable(e.NewRole),
		windowStart(at, a.window)).Scan(&occurrences, &stored)
	switch {
	case err != nil && rejectedByTheSchema(err):
		// The driver text may quote the row: say only what happened.
		return invalidEntry("refused by the schema")
	case err != nil:
		return fmt.Errorf("pgstore: append denial: %w", err)
	case !occurrences.Valid:
		return audit.ErrDuplicate
	case occurrences.Int64 == 1 && !stored:
		// The id was taken by a concurrent writer between the guard and the
		// insert: the counter points at an event this call did not write.
		return audit.ErrDuplicate
	case occurrences.Int64 == 1:
		if a.m != nil {
			a.m.DenialRecorded()
		}
	default:
		if a.m != nil {
			a.m.DenialAggregated()
		}
	}
	return nil
}

// windowStart is the start of the window of length w that holds t, counted
// from the Unix epoch. Microseconds keep every date the journal accepts
// (years 1 to 9999) in range.
func windowStart(t time.Time, w time.Duration) time.Time {
	us := t.UnixMicro()
	step := w.Microseconds()
	start := us - us%step
	if us%step < 0 {
		start -= step
	}
	return time.UnixMicro(start).UTC()
}
