package audit

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Retention bounds. The floor stops a mistyped setting from emptying the
// journal at the next purge.
const (
	DefaultRetention = 365 * 24 * time.Hour
	MinRetention     = 30 * 24 * time.Hour
	MaxRetention     = 3650 * 24 * time.Hour
)

// Retention is how long events stay readable. It is one period for the whole
// platform; the zero value means DefaultRetention. An event older than the
// period is invisible to Reader immediately and is deleted by the next Purge.
type Retention struct{ period time.Duration }

// NewRetention returns d, which must lie within MinRetention and MaxRetention.
func NewRetention(d time.Duration) (Retention, error) {
	if d < MinRetention || d > MaxRetention {
		return Retention{}, fmt.Errorf("%w: %v is outside %v to %v", ErrInvalidRetention, d, MinRetention, MaxRetention)
	}
	return Retention{period: d}, nil
}

// ParseRetentionDays reads a whole number of days, for instance from the
// environment variable the configuration layer will name. Empty means the
// default.
func ParseRetentionDays(s string) (Retention, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Retention{}, nil
	}
	n, err := strconv.ParseInt(s, 10, 32)
	if err != nil {
		return Retention{}, fmt.Errorf("%w: not a whole number of days", ErrInvalidRetention)
	}
	// Check days before conversion to nanoseconds can overflow.
	if n < int64(MinRetention/(24*time.Hour)) || n > int64(MaxRetention/(24*time.Hour)) {
		return Retention{}, ErrInvalidRetention
	}
	return NewRetention(time.Duration(n) * 24 * time.Hour)
}

// Period returns the effective period.
func (r Retention) Period() time.Duration {
	if r.period == 0 {
		return DefaultRetention
	}
	return r.period
}

// Horizon is the oldest time still retained at now.
func (r Retention) Horizon(now time.Time) time.Time { return now.Add(-r.Period()) }

// Purge deletes the events past the retention at now and returns their count.
// It is meant for a periodic platform job. Deleting is not an administrator
// action: no tenant role can trigger it.
func Purge(ctx context.Context, p Purger, r Retention, now time.Time) (int64, error) {
	n, err := p.DeleteBefore(ctx, r.Horizon(now).UTC())
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return n, nil
}
