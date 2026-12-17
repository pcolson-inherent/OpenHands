package groupsync

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
)

const (
	// DefaultMaxValidity is how long a synchronized membership stays valid
	// after a successful reconciliation without renewal.
	DefaultMaxValidity = 15 * time.Minute
	// MaxValidityCap is the hard upper bound of MaxValidity. A deployment may
	// shorten it but can never configure a longer lifetime.
	MaxValidityCap = 15 * time.Minute

	maxReconcileAttempts = 4
)

// Options configures deterministic time and the maximum synchronized validity.
// A zero MaxValidity selects DefaultMaxValidity.
type Options struct {
	MaxValidity time.Duration
	Now         func() time.Time
}

// Result is the outcome of one successful reconciliation. Grants is the full
// synchronized set now stored for UserID; an empty slice means every obsolete
// synchronized grant was revoked.
type Result struct {
	UserID access.UserID
	Grants []Grant
}

// Engine reconciles verified OIDC group claims into synchronized memberships.
type Engine struct {
	store       Store
	mappings    *MappingTable
	maxValidity time.Duration
	now         func() time.Time
}

// NewEngine validates configuration and returns an Engine. A nil store, nil
// mapping table, non-positive validity or validity above MaxValidityCap is
// refused so a misconfiguration stops the caller at startup.
func NewEngine(store Store, mappings *MappingTable, opts Options) (*Engine, error) {
	if store == nil {
		return nil, errors.New("groupsync: storage is required")
	}
	if mappings == nil {
		return nil, errors.New("groupsync: explicit mapping table is required")
	}
	maxValidity := opts.MaxValidity
	if maxValidity == 0 {
		maxValidity = DefaultMaxValidity
	}
	if maxValidity <= 0 || maxValidity > MaxValidityCap {
		return nil, fmt.Errorf("groupsync: max validity must be in (0, %s]", MaxValidityCap)
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Engine{store: store, mappings: mappings, maxValidity: maxValidity, now: now}, nil
}

// Reconcile replaces the account's synchronized memberships with the set
// derived from verified claims and the explicit mapping table, in one atomic
// store transaction.
//
// Unknown issuers and unknown groups grant nothing. Invalid claims are refused
// before any write; an unprovisioned account returns ErrAccountNotFound and
// writes nothing. Claims with no mapped group still reconcile, revoking all
// previously synchronized memberships for that account while preserving manual
// memberships. Each grant expires at now + MaxValidity; renewal extends it.
//
// Every storage failure other than the known sentinels becomes ErrUnavailable
// and the caller must fail closed. No kagent call or local-mode fallback is
// performed here.
func (e *Engine) Reconcile(ctx context.Context, claims VerifiedClaims) (Result, error) {
	normalized, err := normalizeClaims(claims)
	if err != nil {
		return Result{}, err
	}
	expires := e.now().UTC().Add(e.maxValidity)
	grants := e.desiredGrants(normalized, expires)

	var lastErr error
	for attempt := 0; attempt < maxReconcileAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return Result{}, &unavailableError{cause: err}
		}
		var result Result
		err := e.store.InTx(ctx, func(tx Tx) error {
			result = Result{}
			userID, err := tx.ResolveUser(ctx, normalized.Issuer, normalized.Subject)
			if err != nil {
				return err
			}
			if _, err := access.ParseUserID(userID.String()); err != nil {
				return err
			}
			if err := tx.ReplaceSyncedMemberships(ctx, userID, cloneGrants(grants)); err != nil {
				return err
			}
			result = Result{UserID: userID, Grants: cloneGrants(grants)}
			return nil
		})
		if err == nil {
			return result, nil
		}
		lastErr = err
		if !errors.Is(err, ErrRetry) {
			break
		}
	}
	if lastErr == nil {
		lastErr = ErrUnavailable
	}
	return Result{}, collapseError(lastErr)
}

func collapseError(err error) error {
	for _, known := range []error{ErrAccountNotFound, ErrInvalidGrant, ErrInvalidTarget} {
		if errors.Is(err, known) {
			return known
		}
	}
	return &unavailableError{cause: err}
}

func (e *Engine) desiredGrants(claims VerifiedClaims, expires time.Time) []Grant {
	byTenant := make(map[string]Grant)
	for _, group := range claims.Groups {
		m, ok := e.mappings.Lookup(claims.Issuer, group)
		if !ok || !CanSyncRole(m.MaxRole) {
			continue
		}
		g := Grant{TenantID: m.TenantID, Role: m.MaxRole, ExpiresAt: expires}
		key := m.TenantID.String()
		existing, found := byTenant[key]
		if !found || roleRank(g.Role) > roleRank(existing.Role) {
			byTenant[key] = g
		}
	}
	if len(byTenant) == 0 {
		return nil
	}
	out := make([]Grant, 0, len(byTenant))
	for _, g := range byTenant {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].TenantID.String() < out[j].TenantID.String()
	})
	return out
}

func cloneGrants(grants []Grant) []Grant {
	if len(grants) == 0 {
		return nil
	}
	out := make([]Grant, len(grants))
	copy(out, grants)
	return out
}
