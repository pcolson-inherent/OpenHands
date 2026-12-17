package session

import (
	"context"
	"slices"
	"sync"
	"time"
)

// MemoryStore is a bounded in-process Store. It is correct for a single
// gateway replica only and loses every session on restart. It exists for
// tests and for single-replica deployments; the durable, shared store comes
// with the database lot (#4) and must pass sessiontest.RunStoreContract.
type MemoryStore struct {
	mu   sync.Mutex
	max  int
	byID map[string]*Record
	// byKey maps both current and previous keys to a session id.
	byKey map[string]string
}

// NewMemoryStore returns a MemoryStore holding at most max sessions
// (10000 when max <= 0).
func NewMemoryStore(max int) *MemoryStore {
	if max <= 0 {
		max = 10000
	}
	return &MemoryStore{max: max, byID: map[string]*Record{}, byKey: map[string]string{}}
}

func clone(r Record) Record {
	r.Profile.Groups = slices.Clone(r.Profile.Groups)
	r.Profile.RealmRoles = slices.Clone(r.Profile.RealmRoles)
	r.SealedTokens = slices.Clone(r.SealedTokens)
	return r
}

// Create implements Store.
func (s *MemoryStore) Create(_ context.Context, rec Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.byID[rec.ID]; dup {
		return ErrConflict
	}
	if _, dup := s.byKey[rec.Key]; dup {
		return ErrConflict
	}
	if len(s.byID) >= s.max {
		return ErrFull
	}
	c := clone(rec)
	s.byID[rec.ID] = &c
	s.byKey[rec.Key] = rec.ID
	if rec.PreviousKey != "" {
		s.byKey[rec.PreviousKey] = rec.ID
	}
	return nil
}

// GetByKey implements Store.
func (s *MemoryStore) GetByKey(_ context.Context, key string) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byKey[key]
	if !ok {
		return Record{}, ErrNotFound
	}
	return clone(*s.byID[id]), nil
}

// GetByID implements Store.
func (s *MemoryStore) GetByID(_ context.Context, id string) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byID[id]
	if !ok {
		return Record{}, ErrNotFound
	}
	return clone(*r), nil
}

// Touch implements Store.
func (s *MemoryStore) Touch(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byID[id]
	if !ok {
		return ErrNotFound
	}
	if at.After(r.LastSeenAt) {
		r.LastSeenAt = at
	}
	return nil
}

// Rotate implements Store.
func (s *MemoryStore) Rotate(_ context.Context, id, oldKey, newKey string, graceUntil, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byID[id]
	if !ok {
		return ErrNotFound
	}
	if r.Key != oldKey {
		return ErrStaleKey
	}
	if _, dup := s.byKey[newKey]; dup {
		return ErrConflict
	}
	if r.PreviousKey != "" {
		delete(s.byKey, r.PreviousKey)
	}
	r.PreviousKey, r.PreviousValidUntil = oldKey, graceUntil
	r.Key, r.RotatedAt = newKey, at
	s.byKey[newKey] = id
	return nil
}

func (s *MemoryStore) deleteLocked(id string) {
	r, ok := s.byID[id]
	if !ok {
		return
	}
	delete(s.byKey, r.Key)
	if r.PreviousKey != "" {
		delete(s.byKey, r.PreviousKey)
	}
	delete(s.byID, id)
}

func (s *MemoryStore) Expire(_ context.Context, id string, now, idleBefore time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byID[id]
	if !ok || (r.ExpiresAt.After(now) && r.LastSeenAt.After(idleBefore)) {
		return false, nil
	}
	s.deleteLocked(id)
	return true, nil
}

// Revoke implements Store.
func (s *MemoryStore) Revoke(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleteLocked(id)
	return nil
}

// RevokeSubject implements Store.
func (s *MemoryStore) RevokeSubject(_ context.Context, issuer, subject string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for id, r := range s.byID {
		if r.Profile.Issuer == issuer && r.Profile.Subject == subject {
			ids = append(ids, id)
		}
	}
	for _, id := range ids {
		s.deleteLocked(id)
	}
	return ids, nil
}

// Purge implements Store.
func (s *MemoryStore) Purge(_ context.Context, expiredBefore, idleBefore time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var dead []string
	for id, r := range s.byID {
		if !r.ExpiresAt.After(expiredBefore) || !r.LastSeenAt.After(idleBefore) {
			dead = append(dead, id)
		}
	}
	for _, id := range dead {
		s.deleteLocked(id)
	}
	return len(dead), nil
}
