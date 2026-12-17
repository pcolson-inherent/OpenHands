// Package audittest holds test doubles and a contract suite for the audit
// store. It is meant for tests only: production code never imports it.
package audittest

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
)

// MemoryStore is an in-memory implementation of audit.Appender, audit.Querier
// and audit.Purger that follows their documented contract.
type MemoryStore struct {
	mu     sync.Mutex
	events map[string]audit.Event
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore { return &MemoryStore{events: map[string]audit.Event{}} }

// Append implements audit.Appender.
func (s *MemoryStore) Append(_ context.Context, e audit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.events[e.ID]; dup {
		return audit.ErrDuplicate
	}
	s.events[e.ID] = e
	return nil
}

// newestFirst orders by time then id, both descending.
func newestFirst(evs []audit.Event) {
	sort.Slice(evs, func(i, j int) bool {
		if !evs[i].Time.Equal(evs[j].Time) {
			return evs[i].Time.After(evs[j].Time)
		}
		return evs[i].ID > evs[j].ID
	})
}

func cursorOf(e audit.Event) string { return fmt.Sprintf("%d.%s", e.Time.UnixMicro(), e.ID) }

func parseCursor(c string) (int64, string, error) {
	micro, id, ok := strings.Cut(c, ".")
	if !ok {
		return 0, "", audit.ErrInvalidQuery
	}
	n, err := strconv.ParseInt(micro, 10, 64)
	if err != nil || id == "" {
		return 0, "", audit.ErrInvalidQuery
	}
	return n, id, nil
}

// Query implements audit.Querier.
func (s *MemoryStore) Query(_ context.Context, q audit.Query) (audit.Page, error) {
	if q.Tenant.String() == "" || q.Limit < 1 {
		return audit.Page{}, audit.ErrInvalidQuery
	}
	var curMicro int64
	var curID string
	if q.Cursor != "" {
		var err error
		if curMicro, curID, err = parseCursor(q.Cursor); err != nil {
			return audit.Page{}, err
		}
	}
	s.mu.Lock()
	var match []audit.Event
	for _, e := range s.events {
		switch {
		case e.Tenant != q.Tenant:
		case !q.Since.IsZero() && e.Time.Before(q.Since):
		case !q.Until.IsZero() && !e.Time.Before(q.Until):
		case q.Actor.String() != "" && e.Actor != q.Actor:
		case q.Operation != "" && e.Operation != q.Operation:
		case q.Outcome != "" && e.Outcome != q.Outcome:
		case q.Cursor != "" && !(e.Time.UnixMicro() < curMicro || (e.Time.UnixMicro() == curMicro && e.ID < curID)):
		default:
			match = append(match, e)
		}
	}
	s.mu.Unlock()

	newestFirst(match)
	page := audit.Page{}
	if len(match) > q.Limit {
		match = match[:q.Limit]
		page.Next = cursorOf(match[len(match)-1])
	}
	page.Events = match
	return page, nil
}

// DeleteBefore implements audit.Purger.
func (s *MemoryStore) DeleteBefore(_ context.Context, cutoff time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for id, e := range s.events {
		if e.Time.Before(cutoff) {
			delete(s.events, id)
			n++
		}
	}
	return n, nil
}

// Len is the number of stored events, whatever their tenant.
func (s *MemoryStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events)
}

// Events returns every stored event, oldest first.
func (s *MemoryStore) Events() []audit.Event {
	s.mu.Lock()
	out := make([]audit.Event, 0, len(s.events))
	for _, e := range s.events {
		out = append(out, e)
	}
	s.mu.Unlock()
	newestFirst(out)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}
