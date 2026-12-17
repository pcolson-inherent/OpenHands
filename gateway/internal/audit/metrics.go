package audit

import "sync/atomic"

// Metrics counts what happens to the entries the journal is given, so that a
// refusal that was folded into a counter and a write that failed are never
// mixed up: the first is the journal working as designed under a burst, the
// second is the journal not working.
//
// An implementation must be safe for concurrent use, cheap and free of
// labels: a metric never carries an account, a tenant or any entry field.
type Metrics interface {
	// DenialRecorded reports the first refusal of a window, written as an
	// event.
	DenialRecorded()
	// DenialAggregated reports a repeated refusal folded into the counter of
	// the first one. Nothing else was written for it.
	DenialAggregated()
	// WriteFailed reports an entry the store could not take (the store was
	// unavailable). o is the outcome of the entry, allow or deny. An entry
	// refused for its own shape (ErrInvalidEntry) is not a failed write.
	WriteFailed(o Outcome)
}

// Counters is an in-process Metrics. The zero value is ready.
type Counters struct {
	recorded, aggregated, failedAllow, failedDeny atomic.Uint64
}

var _ Metrics = (*Counters)(nil)

// DenialRecorded implements Metrics.
func (c *Counters) DenialRecorded() { c.recorded.Add(1) }

// DenialAggregated implements Metrics.
func (c *Counters) DenialAggregated() { c.aggregated.Add(1) }

// WriteFailed implements Metrics.
func (c *Counters) WriteFailed(o Outcome) {
	if o == OutcomeDeny {
		c.failedDeny.Add(1)
		return
	}
	c.failedAllow.Add(1)
}

// CounterSnapshot is a reading of Counters. The fields are independent
// counters: a reading taken during a burst is not a transaction.
type CounterSnapshot struct {
	// DenialsRecorded counts the refusals written as events (the first of each
	// window).
	DenialsRecorded uint64
	// DenialsAggregated counts the refusals folded into a counter.
	DenialsAggregated uint64
	// WriteFailuresAllow and WriteFailuresDeny count the entries the store
	// could not take, by outcome.
	WriteFailuresAllow, WriteFailuresDeny uint64
}

// Snapshot returns the current values.
func (c *Counters) Snapshot() CounterSnapshot {
	return CounterSnapshot{
		DenialsRecorded:    c.recorded.Load(),
		DenialsAggregated:  c.aggregated.Load(),
		WriteFailuresAllow: c.failedAllow.Load(),
		WriteFailuresDeny:  c.failedDeny.Load(),
	}
}
