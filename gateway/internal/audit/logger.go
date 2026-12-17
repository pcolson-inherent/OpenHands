package audit

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"
)

// LoggerOptions tunes a Logger. The zero value is production ready.
type LoggerOptions struct {
	// Clock is the server clock. Default time.Now.
	Clock func() time.Time
	// NewID returns a canonical lowercase UUID. Default: a random v4.
	NewID func() (string, error)
	// OnError receives the cause of a store failure, which Record does not
	// return to its caller because a driver error may quote data.
	OnError func(error)
	// Metrics counts the entries whose write failed (WriteFailed). Optional.
	// A store that folds repeated refusals reports those itself.
	Metrics Metrics
}

// Logger turns entries into events and appends them.
type Logger struct {
	store Appender
	opt   LoggerOptions
}

// NewLogger returns a Logger writing to store.
func NewLogger(store Appender, opt LoggerOptions) (*Logger, error) {
	if store == nil {
		return nil, errors.New("audit: logger needs a store")
	}
	if opt.Clock == nil {
		opt.Clock = time.Now
	}
	if opt.NewID == nil {
		opt.NewID = randomUUID
	}
	return &Logger{store: store, opt: opt}, nil
}

// Record validates e, stamps it with the server time and a fresh id, and
// appends it. It returns ErrInvalidEntry if e does not fit its types, and
// ErrUnavailable if the store failed; in both cases nothing is claimed
// recorded.
//
// A caller that must not act without a trace (a role change, a refusal it
// reports) calls Record before the action and aborts on error.
func (l *Logger) Record(ctx context.Context, e Entry) (Event, error) {
	n, err := e.normalize()
	if err != nil {
		return Event{}, err
	}
	id, err := l.opt.NewID()
	if err != nil {
		return Event{}, l.fail(n.Outcome, err)
	}
	ev := Event{ID: id, Time: l.opt.Clock().UTC().Truncate(time.Microsecond), Entry: n}
	if err := l.store.Append(ctx, ev); err != nil {
		if errors.Is(err, ErrInvalidEntry) {
			// The entry did not fit its type: the store is not at fault.
			return Event{}, l.report(err)
		}
		return Event{}, l.fail(n.Outcome, err)
	}
	return ev, nil
}

func (l *Logger) fail(o Outcome, cause error) error {
	if l.opt.Metrics != nil {
		l.opt.Metrics.WriteFailed(o)
	}
	return l.report(cause)
}

func (l *Logger) report(cause error) error {
	if l.opt.OnError != nil {
		l.opt.OnError(cause)
	}
	return ErrUnavailable
}

func randomUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
