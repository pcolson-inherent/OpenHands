package provisiontest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

func uuid(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012x", n) }

func tid(t *testing.T, n int) tenant.ID {
	t.Helper()
	id, err := tenant.Parse(uuid(n))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// RunStoreContract checks the behaviour the provision package relies on. The
// real store must pass it, against a database with the production schema (#4),
// before Provision is wired to it. newStore must return an empty store.
func RunStoreContract(t *testing.T, newStore func(t *testing.T) provision.Store) {
	ctx := context.Background()

	upsert := func(t *testing.T, s provision.Store, issuer, subject string, cand int) provision.AccountID {
		t.Helper()
		var id provision.AccountID
		err := s.InTx(ctx, func(tx provision.Tx) error {
			var err error
			id, err = tx.UpsertAccount(ctx, provision.AccountUpsert{
				Issuer: issuer, Subject: subject,
				CandidateID: provision.AccountID(uuid(cand)),
			})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	ensure := func(t *testing.T, s provision.Store, owner provision.AccountID, cand int) tenant.ID {
		t.Helper()
		var id tenant.ID
		err := s.InTx(ctx, func(tx provision.Tx) error {
			var err error
			id, err = tx.EnsurePersonalTenant(ctx, owner, tid(t, cand))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	t.Run("upsert is keyed by the exact issuer and subject pair", func(t *testing.T) {
		s := newStore(t)
		a := upsert(t, s, "https://idp/realm", "sub-1", 1)
		if again := upsert(t, s, "https://idp/realm", "sub-1", 2); again != a {
			t.Errorf("same pair, new candidate: %s, want %s", again, a)
		}
		if other := upsert(t, s, "https://idp/realm", "sub-2", 3); other == a {
			t.Error("other subject joined the same account")
		}
		if other := upsert(t, s, "https://other-idp/realm", "sub-1", 4); other == a {
			t.Error("same subject, other issuer joined the same account")
		}
		if other := upsert(t, s, "https://idp/realm", "SUB-1", 5); other == a {
			t.Error("a case variant of the subject joined the same account")
		}
	})

	t.Run("pairs that collide when concatenated stay distinct", func(t *testing.T) {
		s := newStore(t)
		a := upsert(t, s, "a|b", "c", 1)
		b := upsert(t, s, "a", "b|c", 2)
		c := upsert(t, s, "a/b", "c", 3)
		if a == b || a == c || b == c {
			t.Errorf("ambiguous keys merged: %s %s %s", a, b, c)
		}
	})

	t.Run("personal tenant is one per owner and the first writer wins", func(t *testing.T) {
		s := newStore(t)
		owner := upsert(t, s, "i", "s", 1)
		first := ensure(t, s, owner, 10)
		if again := ensure(t, s, owner, 11); again != first {
			t.Errorf("second ensure returned %s, want %s", again, first)
		}
		other := upsert(t, s, "i", "s2", 2)
		if t2 := ensure(t, s, other, 12); t2 == first {
			t.Error("two owners share a personal tenant")
		}
	})

	t.Run("a failed transaction leaves nothing behind", func(t *testing.T) {
		s := newStore(t)
		boom := errors.New("boom")
		err := s.InTx(ctx, func(tx provision.Tx) error {
			owner, err := tx.UpsertAccount(ctx, provision.AccountUpsert{Issuer: "i", Subject: "s", CandidateID: provision.AccountID(uuid(1))})
			if err != nil {
				return err
			}
			if _, err := tx.EnsurePersonalTenant(ctx, owner, tid(t, 10)); err != nil {
				return err
			}
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatalf("InTx error = %v, want boom", err)
		}
		if got := upsert(t, s, "i", "s", 2); got != provision.AccountID(uuid(2)) {
			t.Errorf("rolled back account survived as %s", got)
		}
		if got := ensure(t, s, provision.AccountID(uuid(2)), 11); got != tid(t, 11) {
			t.Errorf("rolled back tenant survived as %s", got)
		}
	})

	t.Run("concurrent logins of one identity end with one account and one tenant", func(t *testing.T) {
		s := newStore(t)
		const n = 32
		accounts := make([]provision.AccountID, n)
		tenants := make([]tenant.ID, n)
		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for attempt := 0; attempt < 8; attempt++ {
					err := s.InTx(ctx, func(tx provision.Tx) error {
						a, err := tx.UpsertAccount(ctx, provision.AccountUpsert{Issuer: "i", Subject: "s", CandidateID: provision.AccountID(uuid(100 + i))})
						if err != nil {
							return err
						}
						accounts[i] = a
						tenants[i], err = tx.EnsurePersonalTenant(ctx, a, tid(t, 200+i))
						return err
					})
					if errors.Is(err, provision.ErrRetry) {
						continue
					}
					if err != nil {
						errs <- err
					}
					return
				}
				errs <- errors.New("still conflicting after 8 attempts")
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}
		for i := 1; i < n; i++ {
			if accounts[i] != accounts[0] || tenants[i] != tenants[0] {
				t.Fatalf("login %d got %s/%s, login 0 got %s/%s", i, accounts[i], tenants[i], accounts[0], tenants[0])
			}
		}
	})
}
