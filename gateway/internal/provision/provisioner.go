package provision

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// maxAttempts bounds the re-runs of a transaction that lost a conflict.
const maxAttempts = 4

// IDGenerator returns a new canonical lowercase UUID. It must be unguessable:
// ids are never derived from claims.
type IDGenerator func() (string, error)

// Option configures a Provisioner.
type Option func(*Provisioner)

// WithIDGenerator replaces the default random UUIDv4 generator (tests).
func WithIDGenerator(g IDGenerator) Option { return func(p *Provisioner) { p.newID = g } }

// Result is the outcome of a provisioning. It holds ids only.
type Result struct {
	AccountID AccountID
	// PersonalTenant is the zero value when the policy gives no personal space.
	PersonalTenant tenant.ID
	// Groups are the verified group claims, normalised, when the policy uses
	// groups. This package does not map them to tenants nor store them.
	Groups []string
}

// HasPersonalTenant reports whether the account has a personal space under the
// current policy.
func (r Result) HasPersonalTenant() bool { return r.PersonalTenant != tenant.ID{} }

// String omits group names: they are personal data.
func (r Result) String() string {
	return fmt.Sprintf("provision.Result{account:%s personal:%q groups:%d}", r.AccountID, r.PersonalTenant.String(), len(r.Groups))
}

// Provisioner creates the account and its personal space at login.
type Provisioner struct {
	store  Store
	policy Policy
	newID  IDGenerator
}

// New validates the policy and returns a Provisioner. It refuses a nil store
// and an invalid policy so that misconfiguration stops the gateway at start.
func New(store Store, policy Policy, opts ...Option) (*Provisioner, error) {
	if store == nil {
		return nil, errors.New("provision: nil store")
	}
	if !policy.valid() {
		return nil, fmt.Errorf("%w: want personal, groups or both", ErrInvalidPolicy)
	}
	p := &Provisioner{store: store, policy: policy, newID: randomUUID}
	for _, o := range opts {
		o(p)
	}
	return p, nil
}

// Provision is idempotent. For a verified identity it ensures, in one
// transaction, the account keyed by (issuer, subject) and, if the policy has a
// personal space, its single personal tenant. Calling it again, concurrently or
// after an email change, returns the same ids.
//
// The account is never found by email. On any failure no Result is returned
// and the caller must refuse the login: ErrInvalidIdentity (do not retry) or
// ErrUnavailable (store failure, retry later). Neither error text contains
// identity data.
func (p *Provisioner) Provision(ctx context.Context, id Identity) (Result, error) {
	if err := id.validate(); err != nil {
		return Result{}, err
	}

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return Result{}, &unavailableError{cause: err}
		}
		res, err := p.attempt(ctx, id)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !errors.Is(err, ErrRetry) {
			break
		}
	}
	return Result{}, &unavailableError{cause: lastErr}
}

func (p *Provisioner) attempt(ctx context.Context, id Identity) (Result, error) {
	// Candidates are drawn per attempt: a failed attempt is rolled back, so no
	// id from it survives.
	accountCand, err := p.newID()
	if err != nil {
		return Result{}, fmt.Errorf("account id: %w", err)
	}
	var tenantCand tenant.ID
	if p.policy.personal() {
		s, err := p.newID()
		if err != nil {
			return Result{}, fmt.Errorf("tenant id: %w", err)
		}
		if tenantCand, err = tenant.Parse(s); err != nil {
			return Result{}, fmt.Errorf("tenant id: %w", err)
		}
	}
	if !canonicalID(accountCand) {
		return Result{}, errors.New("account id is not a canonical uuid")
	}

	var res Result
	err = p.store.InTx(ctx, func(tx Tx) error {
		res = Result{} // fn can run again: never carry state between runs
		acct, err := tx.UpsertAccount(ctx, AccountUpsert{
			Issuer:      id.Issuer,
			Subject:     id.Subject,
			CandidateID: AccountID(accountCand),
		})
		if err != nil {
			return err
		}
		res.AccountID = acct
		if p.policy.personal() {
			t, err := tx.EnsurePersonalTenant(ctx, acct, tenantCand)
			if err != nil {
				return err
			}
			res.PersonalTenant = t
		}
		if p.policy.groups() {
			res.Groups = normalizeGroups(id.Groups)
		}
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return res, nil
}

func canonicalID(s string) bool {
	_, err := tenant.Parse(s)
	return err == nil
}

// randomUUID returns a random (version 4) UUID in canonical lowercase form.
func randomUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}
