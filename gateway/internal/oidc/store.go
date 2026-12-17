package oidc

import (
	"context"
	"errors"
	"sync"
	"time"
)

var (
	// ErrTransactionNotFound is returned by Take for an unknown, expired or
	// already consumed state.
	ErrTransactionNotFound = errors.New("oidc: transaction not found")
	// ErrSessionCapacity signals that the session creator reached its quota.
	ErrSessionCapacity = errors.New("oidc: session capacity reached")
	// ErrStoreFull is returned by Save when the store refuses new logins.
	ErrStoreFull = errors.New("oidc: transaction store is full")
)

// Transaction is the server side record of one login in flight.
type Transaction struct {
	Nonce        string
	CodeVerifier string
	ReturnTo     string
	// BindingHash is the SHA-256 of the secret kept in the browser's cookie.
	BindingHash [32]byte
	ExpiresAt   time.Time
}

// TransactionStore keeps login transactions between /login and /callback.
// Keys are SHA-256 digests of the state, never the state itself.
//
// Take must be atomic and destructive: among concurrent callers, exactly one
// receives a given transaction. That is what makes state and nonce single use.
// A store shared by several gateway replicas (Postgres, Redis) must provide the
// same guarantee, for instance with DELETE ... RETURNING or GETDEL.
type TransactionStore interface {
	Save(ctx context.Context, key string, tx Transaction) error
	Take(ctx context.Context, key string) (Transaction, error)
}

// MemoryStore is a bounded in-process TransactionStore. It is only correct for
// a single gateway replica (or sticky routing) and loses logins in flight on
// restart.
type MemoryStore struct {
	mu      sync.Mutex
	now     func() time.Time
	max     int
	entries map[string]Transaction
}

// NewMemoryStore returns a MemoryStore holding at most max transactions.
func NewMemoryStore(now func() time.Time, max int) *MemoryStore {
	if now == nil {
		now = time.Now
	}
	if max <= 0 {
		max = 10000
	}
	return &MemoryStore{now: now, max: max, entries: make(map[string]Transaction)}
}

// Save implements TransactionStore.
func (s *MemoryStore) Save(_ context.Context, key string, tx Transaction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) >= s.max {
		s.purgeLocked()
		if len(s.entries) >= s.max {
			return ErrStoreFull
		}
	}
	s.entries[key] = tx
	return nil
}

// Take implements TransactionStore.
func (s *MemoryStore) Take(_ context.Context, key string) (Transaction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, ok := s.entries[key]
	if !ok {
		return Transaction{}, ErrTransactionNotFound
	}
	delete(s.entries, key)
	if !tx.ExpiresAt.After(s.now()) {
		return Transaction{}, ErrTransactionNotFound
	}
	return tx, nil
}

func (s *MemoryStore) purgeLocked() {
	now := s.now()
	for k, tx := range s.entries {
		if !tx.ExpiresAt.After(now) {
			delete(s.entries, k)
		}
	}
}
