package session

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Causes a flow context is cancelled with; read them with context.Cause.
var (
	// ErrRevoked: the session was logged out, revoked or replayed.
	ErrRevoked = errors.New("session: revoked")
	// ErrExpired: the session reached its absolute or idle expiry.
	ErrExpired = errors.New("session: expired")
	// ErrUnavailable: the session store failed, so validity cannot be proven.
	ErrUnavailable = errors.New("session: store unavailable")
)

type flow struct {
	sessionID string
	cancel    context.CancelCauseFunc
}

// flowRegistry tracks the long lived requests (SSE, WebSocket, long polling)
// served for each session on this replica, so that ending a session ends them.
type flowRegistry struct {
	mu    sync.Mutex
	flows map[string]map[*flow]struct{}
}

func (r *flowRegistry) add(f *flow) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.flows == nil {
		r.flows = map[string]map[*flow]struct{}{}
	}
	if r.flows[f.sessionID] == nil {
		r.flows[f.sessionID] = map[*flow]struct{}{}
	}
	r.flows[f.sessionID][f] = struct{}{}
}

func (r *flowRegistry) remove(f *flow) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.flows[f.sessionID], f)
	if len(r.flows[f.sessionID]) == 0 {
		delete(r.flows, f.sessionID)
	}
}

// closeSession cancels every flow of a session. The flows deregister
// themselves when their handler returns.
func (r *flowRegistry) closeSession(id string, cause error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for f := range r.flows[id] {
		f.cancel(cause)
	}
}

func (r *flowRegistry) sessionIDs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := make([]string, 0, len(r.flows))
	for id := range r.flows {
		ids = append(ids, id)
	}
	return ids
}

func (r *flowRegistry) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, fs := range r.flows {
		n += len(fs)
	}
	return n
}

// ActiveFlows reports how many flows this replica currently serves.
func (m *Manager) ActiveFlows() int { return m.flows.count() }

// Sweep re-validates every session that has an open flow on this replica and
// closes the flows of those that ended: revoked here or on another replica,
// expired (absolute or idle), or impossible to verify because the store is
// failing. Flows are closed rather than kept when validity cannot be proven.
//
// An open flow is not user activity: it does not postpone the idle expiry.
func (m *Manager) Sweep(ctx context.Context) {
	for _, id := range m.flows.sessionIDs() {
		rec, err := m.cfg.Store.GetByID(ctx, id)
		switch {
		case errors.Is(err, ErrNotFound):
			m.flows.closeSession(id, ErrRevoked)
		case err != nil:
			m.cfg.Logger.Error("session: cannot validate open flows, closing them", "error", err)
			m.flows.closeSession(id, ErrUnavailable)
		case m.dead(rec, m.cfg.Now()):
			now := m.cfg.Now()
			deleted, err := m.cfg.Store.Expire(ctx, id, now, now.Add(-m.cfg.IdleTTL))
			if err != nil {
				m.flows.closeSession(id, ErrUnavailable)
			} else if deleted {
				m.flows.closeSession(id, ErrExpired)
			} else if current, err := m.cfg.Store.GetByID(ctx, id); errors.Is(err, ErrNotFound) {
				m.flows.closeSession(id, ErrRevoked)
			} else if err != nil || m.dead(current, now) {
				m.flows.closeSession(id, ErrUnavailable)
			}
		}
	}
}

// Purge deletes the expired and idle sessions that no request or flow touched.
func (m *Manager) Purge(ctx context.Context) error {
	now := m.cfg.Now()
	_, err := m.cfg.Store.Purge(ctx, now, now.Add(-m.cfg.IdleTTL))
	return err
}

// Run sweeps open flows every SweepInterval and purges dead sessions every
// PurgeInterval until ctx is done. Start it once per process.
func (m *Manager) Run(ctx context.Context) {
	sweep := time.NewTicker(m.cfg.SweepInterval)
	purge := time.NewTicker(m.cfg.PurgeInterval)
	defer sweep.Stop()
	defer purge.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sweep.C:
			m.Sweep(ctx)
		case <-purge.C:
			if err := m.Purge(ctx); err != nil {
				m.cfg.Logger.Error("session: purge failed", "error", err)
			}
		}
	}
}
