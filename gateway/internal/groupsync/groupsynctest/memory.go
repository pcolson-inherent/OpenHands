// Package groupsynctest provides the in-memory Store used by groupsync tests
// and the conformance suite any real Store must pass.
package groupsynctest

import (
	"context"
	"errors"
	"sort"
	"sync"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

type accountKey struct {
	issuer  string
	subject string
}

type membershipKey struct {
	tenantID string
	userID   string
	source   groupsync.Source
}

type state struct {
	accounts    map[accountKey]access.UserID
	tenants     map[string]access.TenantKind
	memberships map[membershipKey]groupsync.Membership
}

func newState() *state {
	return &state{
		accounts:    make(map[accountKey]access.UserID),
		tenants:     make(map[string]access.TenantKind),
		memberships: make(map[membershipKey]groupsync.Membership),
	}
}

func (s *state) clone() *state {
	c := newState()
	for k, v := range s.accounts {
		c.accounts[k] = v
	}
	for k, v := range s.tenants {
		c.tenants[k] = v
	}
	for k, v := range s.memberships {
		c.memberships[k] = v
	}
	return c
}

func (s *state) hasUser(userID access.UserID) bool {
	if _, err := access.ParseUserID(userID.String()); err != nil {
		return false
	}
	for _, u := range s.accounts {
		if u == userID {
			return true
		}
	}
	return false
}

// Memory is a Store whose transactions are serialized and atomic: a failed
// InTx leaves no trace. It models manual and synchronized rows separately, as
// a real adapter must.
type Memory struct {
	mu   sync.Mutex
	data *state
}

// NewMemory returns an empty serializable in-memory store.
func NewMemory() *Memory {
	return &Memory{data: newState()}
}

// InTx implements groupsync.Store.
func (m *Memory) InTx(ctx context.Context, fn func(groupsync.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	work := m.data.clone()
	if err := fn(&memTx{s: work}); err != nil {
		return err
	}
	m.data = work
	return nil
}

// SeedAccount registers an account keyed by the exact issuer and subject pair.
func (m *Memory) SeedAccount(issuer, subject string, user access.UserID) error {
	if issuer == "" || subject == "" {
		return errors.New("groupsynctest: empty issuer or subject")
	}
	if _, err := access.ParseUserID(user.String()); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := accountKey{issuer: issuer, subject: subject}
	if _, exists := m.data.accounts[k]; exists {
		return errors.New("groupsynctest: account pair already exists")
	}
	for _, existing := range m.data.accounts {
		if existing == user {
			return errors.New("groupsynctest: user already has an external reference")
		}
	}
	m.data.accounts[k] = user
	return nil
}

// SeedTenant registers a group or personal tenant.
func (m *Memory) SeedTenant(id tenant.ID, kind access.TenantKind) error {
	if _, err := tenant.Parse(id.String()); err != nil {
		return err
	}
	if kind != access.KindGroup && kind != access.KindPersonal {
		return errors.New("groupsynctest: unknown tenant kind")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.data.tenants[id.String()]; exists {
		return errors.New("groupsynctest: tenant already exists")
	}
	m.data.tenants[id.String()] = kind
	return nil
}

// SeedManual adds a pre-existing manual membership.
func (m *Memory) SeedManual(in groupsync.Membership) error {
	if in.Source != groupsync.SourceManual {
		return errors.New("groupsynctest: SeedManual requires source manual")
	}
	if !validManualRole(in.Role) {
		return errors.New("groupsynctest: unknown manual role")
	}
	if _, err := tenant.Parse(in.TenantID.String()); err != nil {
		return err
	}
	if _, err := access.ParseUserID(in.UserID.String()); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data.tenants[in.TenantID.String()]; !ok {
		return errors.New("groupsynctest: tenant does not exist")
	}
	if !m.data.hasUser(in.UserID) {
		return errors.New("groupsynctest: user does not exist")
	}
	k := membershipKey{tenantID: in.TenantID.String(), userID: in.UserID.String(), source: groupsync.SourceManual}
	if _, exists := m.data.memberships[k]; exists {
		return errors.New("groupsynctest: manual membership already exists")
	}
	in.Source = groupsync.SourceManual
	in.ExpiresAt = in.ExpiresAt.UTC()
	m.data.memberships[k] = in
	return nil
}

func validManualRole(r access.Role) bool {
	switch r {
	case access.RoleOwner, access.RoleAdmin, access.RoleMember, access.RoleReader:
		return true
	}
	return false
}

type memTx struct {
	s *state
}

func (t *memTx) ResolveUser(ctx context.Context, issuer, subject string) (access.UserID, error) {
	if err := ctx.Err(); err != nil {
		return access.UserID{}, err
	}
	user, ok := t.s.accounts[accountKey{issuer: issuer, subject: subject}]
	if !ok {
		return access.UserID{}, groupsync.ErrAccountNotFound
	}
	return user, nil
}

func (t *memTx) ReplaceSyncedMemberships(ctx context.Context, userID access.UserID, grants []groupsync.Grant) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !t.s.hasUser(userID) {
		return groupsync.ErrAccountNotFound
	}
	desired := make(map[string]groupsync.Grant, len(grants))
	for _, g := range grants {
		if err := groupsync.ValidateGrant(g); err != nil {
			return err
		}
		key := g.TenantID.String()
		if _, duplicate := desired[key]; duplicate {
			return groupsync.ErrInvalidGrant
		}
		kind, ok := t.s.tenants[key]
		if !ok || kind != access.KindGroup {
			return groupsync.ErrInvalidTarget
		}
		desired[key] = g
	}

	for k := range t.s.memberships {
		if k.userID == userID.String() && k.source == groupsync.SourceSynced {
			delete(t.s.memberships, k)
		}
	}
	for key, g := range desired {
		k := membershipKey{tenantID: key, userID: userID.String(), source: groupsync.SourceSynced}
		t.s.memberships[k] = groupsync.Membership{
			TenantID:  g.TenantID,
			UserID:    userID,
			Role:      g.Role,
			Source:    groupsync.SourceSynced,
			ExpiresAt: g.ExpiresAt.UTC(),
		}
	}
	return nil
}

func (t *memTx) ListMemberships(ctx context.Context, userID access.UserID) ([]groupsync.Membership, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !t.s.hasUser(userID) {
		return nil, groupsync.ErrAccountNotFound
	}
	out := make([]groupsync.Membership, 0)
	for k, m := range t.s.memberships {
		if k.userID == userID.String() {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ti, tj := out[i].TenantID.String(), out[j].TenantID.String()
		if ti != tj {
			return ti < tj
		}
		return out[i].Source < out[j].Source
	})
	return out, nil
}
