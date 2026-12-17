package tenantscope

import (
	"errors"
	"sync"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

type cacheKey struct {
	tenant tenant.ID
	actor  access.UserID
	// epoch is the rights the account held in the tenant when the entry was
	// stored (Scope.epoch): its membership row and the archived state. An entry
	// is reachable only by a scope of the same epoch.
	epoch string
	key   string
}

// Cache keeps values per tenant, account, rights and key, with a fixed
// capacity. It is an ordinary value owned by the caller, not a global. It is
// reachable only through an open Scope, whose tenant and account the caller
// cannot choose, and a Scope exists only for an account that PostgreSQL showed
// as a member for this very request. The cache therefore never serves a refused
// or revoked account.
//
// The rights are part of the key. An entry stored under one membership is
// invisible to every other: after a removal and a readmission, a demotion, a
// promotion back to the former role, or an archive and a restore, the account
// gets a miss and rebuilds the value under its current rights. This holds even
// when no request reached the cache in between, because the scope's rights come
// from PostgreSQL for each request, not from the cache.
//
// Values are shared by reference: do not mutate a value after Set, and do not
// cache what depends on more than (tenant, account, key). Call Invalidate after
// a write that changes what the entries were built from. Invalidation only
// affects this instance. Mutable data shared by replicas requires an authoritative
// resource version in the key.
type Cache[V any] struct {
	mu      sync.Mutex
	max     int
	barrier time.Time // reject late fills from readers started before cleanup
	entries map[cacheKey]V
	order   []cacheKey // insertion order, oldest first
}

// NewCache returns a cache holding at most max entries; the oldest is evicted.
func NewCache[V any](max int) (*Cache[V], error) {
	if max < 1 {
		return nil, errors.New("tenantscope: cache capacity must be at least 1")
	}
	return &Cache[V]{max: max, entries: make(map[cacheKey]V)}, nil
}

// Get returns the value stored by this tenant and account under key. A closed
// scope always misses.
func (c *Cache[V]) Get(s *Scope, key string) (V, bool) {
	var zero V
	if s.closed.Load() {
		return zero, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.entries[cacheKey{s.tenant, s.actor, s.epoch, key}]
	return v, ok
}

// Set stores v for this tenant, account and rights. A closed scope stores
// nothing. Entries of the same account in the same tenant that were stored under
// other rights are dropped: they can no longer be read, and must not push live
// entries out.
func (c *Cache[V]) Set(s *Scope, key string, v V) {
	if s.closed.Load() {
		return
	}
	k := cacheKey{s.tenant, s.actor, s.epoch, key}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.closed.Load() || !s.started.After(c.barrier) {
		return
	}
	kept := c.order[:0]
	for _, o := range c.order {
		if o.tenant == k.tenant && o.actor == k.actor && o.epoch != k.epoch {
			delete(c.entries, o)
			continue
		}
		kept = append(kept, o)
	}
	c.order = kept
	if _, exists := c.entries[k]; !exists {
		if len(c.order) == c.max {
			delete(c.entries, c.order[0])
			c.order = c.order[1:]
		}
		c.order = append(c.order, k)
	}
	c.entries[k] = v
}

// Invalidate drops every entry of the scope's tenant, for every account. The
// entries of other tenants are untouched.
func (c *Cache[V]) Invalidate(s *Scope) {
	if s.closed.Load() {
		return
	}
	id := s.tenant
	s.invalidations.Store(c, func() { c.drop(id, true) })
	c.drop(id, false)
}

func (c *Cache[V]) drop(id tenant.ID, finished bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A single watermark bounds memory regardless of tenant count. Overlapping
	// readers in other tenants may skip a fill but keep their existing entries.
	if finished {
		c.barrier = time.Now()
	}
	kept := c.order[:0]
	for _, k := range c.order {
		if k.tenant == id {
			delete(c.entries, k)
			continue
		}
		kept = append(kept, k)
	}
	c.order = kept
}
