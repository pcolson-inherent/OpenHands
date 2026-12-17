package audit_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
)

const day = 24 * time.Hour

func TestRetentionDefaultsAndBounds(t *testing.T) {
	var zero audit.Retention
	if zero.Period() != audit.DefaultRetention {
		t.Fatalf("zero value keeps %v, want the default %v", zero.Period(), audit.DefaultRetention)
	}
	cases := []struct {
		in      string
		want    time.Duration
		invalid bool
	}{
		{"", audit.DefaultRetention, false},
		{"  ", audit.DefaultRetention, false},
		{"90", 90 * day, false},
		{"30", audit.MinRetention, false},
		{"29", 0, true},
		{"0", 0, true},
		{"-5", 0, true},
		{"abc", 0, true},
		{"90d", 0, true},
		{"1.5", 0, true},
		{"99999999999999999999", 0, true},
		{"3651", 0, true},
		{"213600", 0, true}, // wraps to about 96 days if multiplied first
	}
	for _, c := range cases {
		r, err := audit.ParseRetentionDays(c.in)
		if c.invalid {
			is(t, err, audit.ErrInvalidRetention)
			continue
		}
		if err != nil || r.Period() != c.want {
			t.Fatalf("ParseRetentionDays(%q) = %v, %v; want %v", c.in, r.Period(), err, c.want)
		}
	}
}

func TestNewRetentionRefusesAPeriodThatWouldPurgeEverything(t *testing.T) {
	for _, d := range []time.Duration{-day, time.Second, audit.MinRetention - 1, audit.MaxRetention + 1} {
		_, err := audit.NewRetention(d)
		is(t, err, audit.ErrInvalidRetention)
	}
	if _, err := audit.NewRetention(audit.MaxRetention); err != nil {
		t.Fatal(err)
	}
}

func TestPurgeRemovesOnlyEventsPastTheRetentionAndKeepsTheRest(t *testing.T) {
	f := newFx(t)
	old := f.record(f.entry(f.tA))
	oldB := f.record(f.entry(f.tB))
	f.clock.Advance(100 * day)
	kept := f.record(f.entry(f.tA))
	r, err := audit.NewRetention(90 * day)
	if err != nil {
		t.Fatal(err)
	}

	n, err := audit.Purge(context.Background(), f.store, r, f.clock.Now())

	if err != nil || n != 2 {
		t.Fatalf("purged %d, %v; want 2", n, err)
	}
	left := f.store.Events()
	if len(left) != 1 || left[0].ID != kept.ID {
		t.Fatalf("after purge: %+v (old %s, oldB %s)", left, old.ID, oldB.ID)
	}
}

type failingPurger struct{}

func (failingPurger) DeleteBefore(context.Context, time.Time) (int64, error) {
	return 0, errors.New("boom")
}

func TestPurgeReportsStoreFailure(t *testing.T) {
	_, err := audit.Purge(context.Background(), failingPurger{}, audit.Retention{}, newClock().Now())
	is(t, err, audit.ErrUnavailable)
}
