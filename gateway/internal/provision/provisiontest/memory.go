// Package provisiontest holds the in-memory Store used by the provision tests
// and the conformance suite that any real Store must pass.
package provisiontest

import (
	"context"
	"errors"
	"sync"

	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

type key struct{ issuer, subject string } // a struct key cannot collide like "a|b"+"c"

// AccountRecord is what Memory keeps for an account: its id and nothing else.
type AccountRecord struct {
	ID provision.AccountID
}

type state struct {
	accounts map[key]AccountRecord
	personal map[provision.AccountID]tenant.ID
	tenants  map[tenant.ID]provision.AccountID
}

func newState() *state {
	return &state{
		accounts: map[key]AccountRecord{},
		personal: map[provision.AccountID]tenant.ID{},
		tenants:  map[tenant.ID]provision.AccountID{},
	}
}

func (s *state) clone() *state {
	c := newState()
	for k, v := range s.accounts {
		c.accounts[k] = v
	}
	for k, v := range s.personal {
		c.personal[k] = v
	}
	for k, v := range s.tenants {
		c.tenants[k] = v
	}
	return c
}

// Memory is a Store whose transactions are serialized and atomic: a failed
// InTx leaves no trace.
type Memory struct {
	mu    sync.Mutex // serializes transactions
	data  *state
	loose bool
	opMu  sync.Mutex // loose mode: makes each single operation atomic
}

// NewMemory returns a serializable in-memory store.
func NewMemory() *Memory { return &Memory{data: newState()} }

// NewLooseMemory returns a store that gives only per-operation atomicity, like
// separate autocommit upserts: transactions run concurrently and a failed one
// is NOT rolled back. It exists to show that Provision stays correct with just
// the unique-key semantics of Tx, and must not be used as a conformance model.
func NewLooseMemory() *Memory { return &Memory{data: newState(), loose: true} }

// InTx implements provision.Store.
func (m *Memory) InTx(ctx context.Context, fn func(provision.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.loose {
		return fn(&tx{m: m, s: m.data, lock: &m.opMu})
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	work := m.data.clone()
	if err := fn(&tx{m: m, s: work}); err != nil {
		return err
	}
	m.data = work
	return nil
}

// Counts returns the number of accounts and of personal tenants stored.
func (m *Memory) Counts() (accounts, personalTenants int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return len(m.data.accounts), len(m.data.personal)
}

// Account returns the stored account for the exact pair (issuer, subject).
func (m *Memory) Account(issuer, subject string) (AccountRecord, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.opMu.Lock()
	defer m.opMu.Unlock()
	r, ok := m.data.accounts[key{issuer, subject}]
	return r, ok
}

type tx struct {
	m    *Memory
	s    *state
	lock *sync.Mutex // nil when the whole transaction is already serialized
}

func (t *tx) do(f func()) {
	if t.lock != nil {
		t.lock.Lock()
		defer t.lock.Unlock()
	}
	f()
}

func (t *tx) UpsertAccount(_ context.Context, a provision.AccountUpsert) (id provision.AccountID, err error) {
	t.do(func() {
		k := key{a.Issuer, a.Subject}
		rec, ok := t.s.accounts[k]
		if !ok {
			if a.CandidateID == "" {
				err = errors.New("provisiontest: empty candidate account id")
				return
			}
			rec.ID = a.CandidateID
		}
		t.s.accounts[k] = rec
		id = rec.ID
	})
	return id, err
}

func (t *tx) EnsurePersonalTenant(_ context.Context, owner provision.AccountID, candidate tenant.ID) (id tenant.ID, err error) {
	t.do(func() {
		if existing, ok := t.s.personal[owner]; ok {
			id = existing
			return
		}
		if _, taken := t.s.tenants[candidate]; taken {
			err = errors.New("provisiontest: tenant id already in use")
			return
		}
		t.s.personal[owner] = candidate
		t.s.tenants[candidate] = owner
		id = candidate
	})
	return id, err
}
