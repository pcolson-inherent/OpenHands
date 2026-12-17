package audit_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/audittest"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

const (
	tenantAID = "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	tenantBID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	aliceID   = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	bobID     = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	carolID   = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	sessionID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	corrHex   = "0123456789abcdef0123456789abcdef"
)

func mustTenant(t testing.TB, s string) tenant.ID {
	t.Helper()
	id, err := tenant.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustUser(t testing.TB, s string) access.UserID {
	t.Helper()
	id, err := access.ParseUserID(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustCorr(t testing.TB, s string) audit.CorrelationID {
	t.Helper()
	c, err := audit.ParseCorrelationID(s)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// fakeClock is a server clock the tests move by hand.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 17, 12, 0, 0, 123456789, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// fx wires a logger and a reader on an in-memory store and a mutable
// membership table.
type fx struct {
	t              testing.TB
	clock          *fakeClock
	store          *audittest.MemoryStore
	members        *memberTable
	logger         *audit.Logger
	reader         *audit.Reader
	tA, tB         tenant.ID
	alice, bob, ca access.UserID
	errs           *errSink
}

type errSink struct {
	mu   sync.Mutex
	errs []error
}

func (s *errSink) add(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errs = append(s.errs, err)
}

func (s *errSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.errs)
}

// memberTable is a MembershipSource whose rows tests can change between calls.
type memberTable struct {
	mu   sync.Mutex
	rows map[[2]string]access.Role
	err  error
	// forged, when set, answers with a membership of this tenant whatever was asked.
	forged *tenant.ID
}

func newMemberTable() *memberTable { return &memberTable{rows: map[[2]string]access.Role{}} }

func (m *memberTable) set(t tenant.ID, u access.UserID, r access.Role) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows[[2]string{t.String(), u.String()}] = r
}

func (m *memberTable) remove(t tenant.ID, u access.UserID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.rows, [2]string{t.String(), u.String()})
}

func (m *memberTable) Membership(_ context.Context, t tenant.ID, u access.UserID) (*access.Membership, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	if m.forged != nil {
		for k, r := range m.rows {
			if k[1] == u.String() {
				return &access.Membership{TenantID: *m.forged, UserID: u, Role: r}, nil
			}
		}
	}
	r, ok := m.rows[[2]string{t.String(), u.String()}]
	if !ok {
		return nil, nil
	}
	return &access.Membership{TenantID: t, UserID: u, Role: r}, nil
}

func newFx(t testing.TB) *fx {
	t.Helper()
	f := &fx{
		t: t, clock: newClock(), store: audittest.NewMemoryStore(), members: newMemberTable(), errs: &errSink{},
		tA: mustTenant(t, tenantAID), tB: mustTenant(t, tenantBID),
		alice: mustUser(t, aliceID), bob: mustUser(t, bobID), ca: mustUser(t, carolID),
	}
	var err error
	f.logger, err = audit.NewLogger(f.store, audit.LoggerOptions{Clock: f.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	f.reader, err = audit.NewReader(audit.ReaderOptions{
		Store: f.store, Authorizer: audit.NewMembershipAuthorizer(f.members), Logger: f.logger,
		Clock: f.clock.Now, OnError: f.errs.add,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// entry is a valid denied-access entry for tenant ten, which tests tweak.
func (f *fx) entry(ten tenant.ID) audit.Entry {
	return audit.Entry{
		Correlation: mustCorr(f.t, corrHex),
		Actor:       f.alice,
		Tenant:      ten,
		Operation:   audit.Operation(access.ActionSessionRead),
		Outcome:     audit.OutcomeDeny,
		Reason:      access.ReasonSessionPrivate,
		Resource:    audit.Resource{Type: audit.ResourceSession, ID: sessionID},
	}
}

func (f *fx) record(e audit.Entry) audit.Event {
	f.t.Helper()
	ev, err := f.logger.Record(context.Background(), e)
	if err != nil {
		f.t.Fatalf("Record: %v", err)
	}
	return ev
}

func (f *fx) list(actor access.UserID, q audit.Query) (audit.Page, error) {
	return f.reader.List(context.Background(), actor, q)
}

func is(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}
