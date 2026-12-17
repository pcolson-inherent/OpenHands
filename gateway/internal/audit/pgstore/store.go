package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Execer is what Appender needs to write: *sql.DB, *sql.Tx and *sql.Conn all
// provide it.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Appender is an audit.Appender over an Execer. Over a *sql.Tx the event is
// part of the caller's transaction.
type Appender struct{ x Execer }

var _ audit.Appender = (*Appender)(nil)

// NewAppender returns an Appender writing through x.
func NewAppender(x Execer) (*Appender, error) {
	if x == nil {
		return nil, errors.New("pgstore: nil executor")
	}
	return &Appender{x: x}, nil
}

// Append implements audit.Appender.
func (a *Appender) Append(ctx context.Context, e audit.Event) error { return appendEvent(ctx, a.x, e) }

// Store is the whole storage contract over a pool: audit.Appender,
// audit.Querier and audit.Purger.
type Store struct{ db *sql.DB }

var (
	_ audit.Appender = (*Store)(nil)
	_ audit.Querier  = (*Store)(nil)
	_ audit.Purger   = (*Store)(nil)
)

// New returns a Store using db. The schema of 0027_audit must already be
// applied.
func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("pgstore: nil database")
	}
	return &Store{db: db}, nil
}

// Append implements audit.Appender. The event is durable when it returns.
func (s *Store) Append(ctx context.Context, e audit.Event) error { return appendEvent(ctx, s.db, e) }

var (
	uuidSyntax = regexp.MustCompile(`\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z`)

	// The range every time has to fall in, so that it is a date the database
	// and the cursor can both express.
	minTime = time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)
	maxTime = time.Date(9999, 12, 31, 23, 59, 59, 999999000, time.UTC)
)

func inRange(t time.Time) bool { return !t.Before(minTime) && !t.After(maxTime) }

func invalidEntry(what string) error { return fmt.Errorf("%w: %s", audit.ErrInvalidEntry, what) }

// check applies every typing rule of the table, so that a refused event never
// costs a failing statement (which would abort a caller's transaction).
func check(e audit.Event) error {
	switch {
	case !uuidSyntax.MatchString(e.ID):
		return invalidEntry("event id must be a canonical uuid")
	case e.Time.IsZero() || !inRange(e.Time.UTC()):
		return invalidEntry("event time out of range")
	}
	return e.Entry.ValidateStored()
}

func nullable[T ~string](v T) sql.NullString {
	return sql.NullString{String: string(v), Valid: v != ""}
}

const insertEvent = `
INSERT INTO audit_events
    (id, occurred_at, tenant_id, actor_id, correlation_id, operation, outcome, reason,
     resource_type, resource_id, previous_role, new_role)
VALUES ($1::uuid, $2::timestamptz, $3::uuid, $4::uuid, $5, $6, $7, $8, $9, $10::uuid, $11, $12)
ON CONFLICT (id) DO NOTHING`

func appendEvent(ctx context.Context, x Execer, e audit.Event) error {
	if err := check(e); err != nil {
		return err
	}
	res, err := x.ExecContext(ctx, insertEvent,
		e.ID, e.Time.UTC().Truncate(time.Microsecond), e.Tenant.String(), e.Actor.String(), e.Correlation.String(),
		string(e.Operation), string(e.Outcome), string(e.Reason), string(e.Resource.Type),
		nullable(e.Resource.ID), nullable(e.PreviousRole), nullable(e.NewRole))
	if err != nil {
		if rejectedByTheSchema(err) {
			// The driver text may quote the row: say only what happened.
			return invalidEntry("refused by the schema")
		}
		return fmt.Errorf("pgstore: append: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("pgstore: append: %w", err)
	}
	if n == 0 {
		return audit.ErrDuplicate
	}
	return nil
}

func invalidQuery(what string) error { return fmt.Errorf("%w: %s", audit.ErrInvalidQuery, what) }

// cursorOf is the position after e in the newest first order.
func cursorOf(e audit.Event) string { return strconv.FormatInt(e.Time.UnixMicro(), 10) + "." + e.ID }

// parseCursor reads a cursor issued by cursorOf, in its only textual form.
func parseCursor(c string) (time.Time, string, error) {
	micro, id, ok := strings.Cut(c, ".")
	if !ok || !uuidSyntax.MatchString(id) {
		return time.Time{}, "", invalidQuery("cursor")
	}
	n, err := strconv.ParseInt(micro, 10, 64)
	if err != nil || strconv.FormatInt(n, 10) != micro {
		return time.Time{}, "", invalidQuery("cursor")
	}
	if n < minTime.UnixMicro() || n > maxTime.UnixMicro() {
		return time.Time{}, "", invalidQuery("cursor")
	}
	return time.UnixMicro(n).UTC(), id, nil
}

// selectEvents reads an event with the count of the repeats folded into it, if
// any (migration 0046). The counter is joined on the event it counts and on its
// tenant, so a counter can never attach to an event of another tenant.
const selectEvents = `
SELECT e.id::text, e.occurred_at, e.tenant_id::text, e.actor_id::text, e.correlation_id, e.operation, e.outcome,
       e.reason, e.resource_type, e.resource_id::text, e.previous_role, e.new_role,
       w.occurrences - 1, w.last_seen_at
FROM audit_events e
LEFT JOIN audit_denial_windows w ON w.first_event_id = e.id AND w.tenant_id = e.tenant_id`

// Query implements audit.Querier: the events of q.Tenant, newest first, one
// page at a time.
func (s *Store) Query(ctx context.Context, q audit.Query) (audit.Page, error) {
	switch {
	case q.Tenant.String() == "":
		return audit.Page{}, invalidQuery("tenant required")
	case q.Limit < 1 || q.Limit > audit.MaxPageSize:
		return audit.Page{}, invalidQuery("page size out of range")
	case q.Operation != "" && !q.Operation.Valid():
		return audit.Page{}, invalidQuery("unknown operation")
	case q.Outcome != "" && !q.Outcome.Valid():
		return audit.Page{}, invalidQuery("unknown outcome")
	case !q.Since.IsZero() && !inRange(q.Since.UTC()), !q.Until.IsZero() && !inRange(q.Until.UTC()):
		return audit.Page{}, invalidQuery("time out of range")
	}

	where := []string{"e.tenant_id = $1::uuid"}
	args := []any{q.Tenant.String()}
	arg := func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) }

	if !q.Since.IsZero() {
		where = append(where, "e.occurred_at >= "+arg(q.Since.UTC())+"::timestamptz")
	}
	if !q.Until.IsZero() {
		where = append(where, "e.occurred_at < "+arg(q.Until.UTC())+"::timestamptz")
	}
	if q.Actor.String() != "" {
		where = append(where, "e.actor_id = "+arg(q.Actor.String())+"::uuid")
	}
	if q.Operation != "" {
		where = append(where, "e.operation = "+arg(string(q.Operation)))
	}
	if q.Outcome != "" {
		where = append(where, "e.outcome = "+arg(string(q.Outcome)))
	}
	if q.Cursor != "" {
		at, id, err := parseCursor(q.Cursor)
		if err != nil {
			return audit.Page{}, err
		}
		where = append(where, "(e.occurred_at, e.id) < ("+arg(at)+"::timestamptz, "+arg(id)+"::uuid)")
	}
	// One more row than asked tells whether another page exists.
	query := selectEvents + " WHERE " + strings.Join(where, " AND ") +
		" ORDER BY e.occurred_at DESC, e.id DESC LIMIT " + arg(q.Limit+1)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		if rejectedByTheSchema(err) {
			return audit.Page{}, invalidQuery("value out of range")
		}
		return audit.Page{}, fmt.Errorf("pgstore: query: %w", err)
	}
	defer rows.Close()

	var page audit.Page
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return audit.Page{}, err
		}
		page.Events = append(page.Events, e)
	}
	if err := rows.Err(); err != nil {
		return audit.Page{}, fmt.Errorf("pgstore: query: %w", err)
	}
	if len(page.Events) > q.Limit {
		page.Events = page.Events[:q.Limit]
		page.Next = cursorOf(page.Events[q.Limit-1])
	}
	return page, nil
}

func scanEvent(rows *sql.Rows) (audit.Event, error) {
	var (
		id, ten, actor, corr, op, outcome, reason, resType string
		at                                                 time.Time
		resID, prev, next                                  sql.NullString
		repeats                                            sql.NullInt64
		lastRepeat                                         sql.NullTime
	)
	if err := rows.Scan(&id, &at, &ten, &actor, &corr, &op, &outcome, &reason, &resType, &resID, &prev, &next,
		&repeats, &lastRepeat); err != nil {
		return audit.Event{}, fmt.Errorf("pgstore: query: %w", err)
	}
	// A stored row that does not parse back is corruption: fail, never skip.
	malformed := func(field string, err error) (audit.Event, error) {
		return audit.Event{}, fmt.Errorf("pgstore: stored event %s has a malformed %s: %w", id, field, err)
	}
	t, err := tenant.Parse(ten)
	if err != nil {
		return malformed("tenant", err)
	}
	a, err := access.ParseUserID(actor)
	if err != nil {
		return malformed("actor", err)
	}
	c, err := audit.ParseCorrelationID(corr)
	if err != nil {
		return malformed("correlation id", err)
	}
	ev := audit.Event{
		ID:   id,
		Time: at.UTC(),
		Entry: audit.Entry{
			Correlation:  c,
			Actor:        a,
			Tenant:       t,
			Operation:    audit.Operation(op),
			Outcome:      audit.Outcome(outcome),
			Reason:       access.Reason(reason),
			Resource:     audit.Resource{Type: audit.ResourceType(resType), ID: resID.String},
			PreviousRole: access.Role(prev.String),
			NewRole:      access.Role(next.String),
		},
	}
	if repeats.Valid && repeats.Int64 > 0 && lastRepeat.Valid {
		ev.Repeats, ev.LastRepeat = repeats.Int64, lastRepeat.Time.UTC()
	}
	return ev, nil
}

// DeleteBefore implements audit.Purger. It runs the platform purge function,
// which only a role granted EXECUTE on it can call.
func (s *Store) DeleteBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	if cutoff.IsZero() {
		return 0, nil // nothing is older than the zero time
	}
	var n int64
	if err := s.db.QueryRowContext(ctx, `SELECT audit_purge_before($1::timestamptz)`, cutoff.UTC()).Scan(&n); err != nil {
		if sqlState(err) == sqlInvalidParameterValue {
			// Migration 0028: the function refuses a cutoff younger than the
			// minimum retention. Nothing was deleted.
			return 0, fmt.Errorf("pgstore: purge refused below the minimum retention: %w", audit.ErrInvalidRetention)
		}
		return 0, fmt.Errorf("pgstore: purge: %w", err)
	}
	return n, nil
}
