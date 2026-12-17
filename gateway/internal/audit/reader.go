package audit

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
)

// ReaderOptions wires a Reader.
type ReaderOptions struct {
	Store      Querier
	Authorizer Authorizer
	// Logger records the reads. It is required: no read goes untraced.
	Logger    Recorder
	Retention Retention
	// Clock is the server clock. Default time.Now.
	Clock func() time.Time
	// OnError receives the causes that Reader hides from its caller.
	OnError func(error)
}

// Reader is the only way to read the journal.
type Reader struct{ o ReaderOptions }

// NewReader returns a Reader. Store, Authorizer and Logger are required.
func NewReader(o ReaderOptions) (*Reader, error) {
	if o.Store == nil || o.Authorizer == nil || o.Logger == nil {
		return nil, errors.New("audit: reader needs a store, an authorizer and a logger")
	}
	if o.Clock == nil {
		o.Clock = time.Now
	}
	return &Reader{o: o}, nil
}

var cursorSyntax = regexp.MustCompile(`\A[A-Za-z0-9_.-]{0,128}\z`)

// List returns one page of the journal of q.Tenant on behalf of actor.
//
// Order of work: the actor is authorised for q.Tenant (refusal: ErrForbidden;
// unknown answer: ErrUnavailable; both traced in q.Tenant); the rest of the
// query is validated; the read is traced; only then the store is queried, and
// every event it returns is checked to belong to q.Tenant (ErrIsolation).
// Events older than the retention are not returned even if still stored.
func (r *Reader) List(ctx context.Context, actor access.UserID, q Query) (Page, error) {
	if actor.String() == "" {
		return Page{}, ErrForbidden
	}
	if q.Tenant.String() == "" {
		return Page{}, ErrInvalidQuery
	}
	corr, ok := CorrelationFrom(ctx)
	if !ok {
		corr = NewCorrelationID()
	}
	trace := func(o Outcome, reason access.Reason) error {
		_, err := r.o.Logger.Record(ctx, Entry{
			Correlation: corr, Actor: actor, Tenant: q.Tenant, Operation: OpAuditRead, Outcome: o, Reason: reason,
			Resource: Resource{Type: ResourceAuditLog, ID: q.Tenant.String()},
		})
		return err
	}

	if err := r.o.Authorizer.AuthorizeRead(ctx, actor, q.Tenant); err != nil {
		reason, out := ReasonAuditForbidden, error(ErrForbidden)
		if errors.Is(err, ErrForbidden) {
			var d *DeniedError
			if errors.As(err, &d) && d.Reason != "" {
				reason = d.Reason
			}
		} else {
			reason, out = ReasonAuthorizerUnavailable, ErrUnavailable
			r.report(err)
		}
		if terr := trace(OutcomeDeny, reason); terr != nil {
			r.report(terr)
		}
		return Page{}, out
	}

	if err := q.normalize(); err != nil {
		return Page{}, err
	}
	if err := trace(OutcomeAllow, access.ReasonAllowed); err != nil {
		r.report(err)
		return Page{}, ErrUnavailable
	}

	if h := r.o.Retention.Horizon(r.o.Clock()).UTC(); q.Since.Before(h) {
		q.Since = h
	}
	if !q.Until.IsZero() && !q.Until.After(q.Since) {
		return Page{}, nil
	}
	page, err := r.o.Store.Query(ctx, q)
	if err != nil {
		if errors.Is(err, ErrInvalidQuery) {
			return Page{}, ErrInvalidQuery
		}
		r.report(err)
		return Page{}, ErrUnavailable
	}
	for _, ev := range page.Events {
		if ev.Tenant != q.Tenant {
			r.report(ErrIsolation)
			return Page{}, ErrIsolation
		}
		if ev.Time.Before(q.Since) || (!q.Until.IsZero() && !ev.Time.Before(q.Until)) {
			r.report(errors.New("audit: event outside requested time range"))
			return Page{}, ErrUnavailable
		}
	}
	return page, nil
}

func (r *Reader) report(err error) {
	if r.o.OnError != nil {
		r.o.OnError(err)
	}
}

// normalize validates the filters and applies the default and the ceiling of
// the page size.
func (q *Query) normalize() error {
	switch {
	case q.Limit < 0:
		return ErrInvalidQuery
	case q.Operation != "" && !q.Operation.Valid():
		return ErrInvalidQuery
	case q.Outcome != "" && !q.Outcome.Valid():
		return ErrInvalidQuery
	case !q.Since.IsZero() && !q.Until.IsZero() && !q.Since.Before(q.Until):
		return ErrInvalidQuery
	case !cursorSyntax.MatchString(q.Cursor):
		return ErrInvalidQuery
	}
	switch {
	case q.Limit == 0:
		q.Limit = DefaultPageSize
	case q.Limit > MaxPageSize:
		q.Limit = MaxPageSize
	}
	return nil
}
