package groupsynctest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Fixture is the store under test plus the deterministic writes a test needs
// to prepare accounts, tenants and pre-existing manual memberships. A real
// PostgreSQL adapter implements it with direct test SQL; it is not part of the
// production Store interface.
type Fixture interface {
	groupsync.Store
	SeedAccount(issuer, subject string, user access.UserID) error
	SeedTenant(id tenant.ID, kind access.TenantKind) error
	SeedManual(m groupsync.Membership) error
}

func uuid(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012x", n) }

func tid(t *testing.T, n int) tenant.ID {
	t.Helper()
	id, err := tenant.Parse(uuid(n))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func uid(t *testing.T, n int) access.UserID {
	t.Helper()
	id, err := access.ParseUserID(uuid(n))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func listMemberships(t *testing.T, store groupsync.Store, user access.UserID) []groupsync.Membership {
	t.Helper()
	var out []groupsync.Membership
	err := store.InTx(context.Background(), func(tx groupsync.Tx) error {
		var err error
		out, err = tx.ListMemberships(context.Background(), user)
		return err
	})
	if err != nil {
		t.Fatalf("ListMemberships: %v", err)
	}
	return out
}

func replace(store groupsync.Store, user access.UserID, grants []groupsync.Grant) error {
	return store.InTx(context.Background(), func(tx groupsync.Tx) error {
		return tx.ReplaceSyncedMemberships(context.Background(), user, grants)
	})
}

func resolve(store groupsync.Store, issuerName, subject string) (access.UserID, error) {
	var user access.UserID
	err := store.InTx(context.Background(), func(tx groupsync.Tx) error {
		var err error
		user, err = tx.ResolveUser(context.Background(), issuerName, subject)
		return err
	})
	return user, err
}

func findMembership(ms []groupsync.Membership, tenantID tenant.ID, source groupsync.Source) (groupsync.Membership, bool) {
	for _, m := range ms {
		if m.TenantID == tenantID && m.Source == source {
			return m, true
		}
	}
	return groupsync.Membership{}, false
}

// RunStoreContract checks every behaviour the groupsync engine relies on. A
// real store must pass it against the production schema before it is wired to
// the engine. newFixture must return an empty store.
func RunStoreContract(t *testing.T, newFixture func(t *testing.T) Fixture) {
	ctx := context.Background()
	expires := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	issuerName := "https://sso.example/realms/openhands"

	t.Run("resolves accounts by exact issuer and subject pair", func(t *testing.T) {
		s := newFixture(t)
		alice, bob, carol := uid(t, 1), uid(t, 2), uid(t, 3)
		if err := s.SeedAccount(issuerName, "sub-1", alice); err != nil {
			t.Fatal(err)
		}
		if err := s.SeedAccount(issuerName, "sub-2", bob); err != nil {
			t.Fatal(err)
		}
		if err := s.SeedAccount("https://other.example/realm", "sub-1", carol); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			issuer, subject string
			want            access.UserID
		}{
			{issuerName, "sub-1", alice},
			{issuerName, "sub-2", bob},
			{"https://other.example/realm", "sub-1", carol},
		} {
			got, err := resolve(s, tc.issuer, tc.subject)
			if err != nil || got != tc.want {
				t.Errorf("ResolveUser(%q,%q) = %s,%v want %s", tc.issuer, tc.subject, got, err, tc.want)
			}
		}
		for _, pair := range [][2]string{
			{issuerName, "SUB-1"},
			{issuerName, "missing"},
			{"https://other.example/realm", "sub-2"},
		} {
			if _, err := resolve(s, pair[0], pair[1]); !errors.Is(err, groupsync.ErrAccountNotFound) {
				t.Errorf("ResolveUser(%q,%q) err = %v, want ErrAccountNotFound", pair[0], pair[1], err)
			}
		}
	})

	t.Run("replaces synchronized set idempotently and preserves manual rows", func(t *testing.T) {
		s := newFixture(t)
		alice := uid(t, 1)
		tA, tB := tid(t, 10), tid(t, 11)
		if err := s.SeedAccount(issuerName, "alice", alice); err != nil {
			t.Fatal(err)
		}
		for _, id := range []tenant.ID{tA, tB} {
			if err := s.SeedTenant(id, access.KindGroup); err != nil {
				t.Fatal(err)
			}
		}
		manualA := groupsync.Membership{TenantID: tA, UserID: alice, Role: access.RoleReader, Source: groupsync.SourceManual}
		manualB := groupsync.Membership{TenantID: tB, UserID: alice, Role: access.RoleOwner, Source: groupsync.SourceManual}
		for _, m := range []groupsync.Membership{manualA, manualB} {
			if err := s.SeedManual(m); err != nil {
				t.Fatal(err)
			}
		}

		grantA := groupsync.Grant{TenantID: tA, Role: access.RoleAdmin, ExpiresAt: expires}
		for i := 0; i < 2; i++ {
			if err := replace(s, alice, []groupsync.Grant{grantA}); err != nil {
				t.Fatalf("replace #%d: %v", i, err)
			}
			ms := listMemberships(t, s, alice)
			if len(ms) != 3 {
				t.Fatalf("memberships after replace #%d = %#v, want 2 manual + 1 synced", i, ms)
			}
			got, ok := findMembership(ms, tA, groupsync.SourceSynced)
			if !ok || got.Role != access.RoleAdmin || !got.ExpiresAt.Equal(expires) {
				t.Fatalf("synced membership = %#v ok=%v", got, ok)
			}
			got, ok = findMembership(ms, tA, groupsync.SourceManual)
			if !ok || got.Role != manualA.Role {
				t.Fatalf("manual same-tenant membership changed: %#v", got)
			}
			got, ok = findMembership(ms, tB, groupsync.SourceManual)
			if !ok || got.Role != manualB.Role {
				t.Fatalf("manual other-tenant membership changed: %#v", got)
			}
		}

		grantB := groupsync.Grant{TenantID: tB, Role: access.RoleMember, ExpiresAt: expires.Add(time.Minute)}
		if err := replace(s, alice, []groupsync.Grant{grantB}); err != nil {
			t.Fatal(err)
		}
		ms := listMemberships(t, s, alice)
		if len(ms) != 3 {
			t.Fatalf("after replacement = %#v, want 2 manual + 1 synced", ms)
		}
		if _, ok := findMembership(ms, tA, groupsync.SourceSynced); ok {
			t.Fatalf("obsolete synced membership was not revoked: %#v", ms)
		}
		if got, ok := findMembership(ms, tB, groupsync.SourceSynced); !ok || got.Role != access.RoleMember {
			t.Fatalf("new synced membership = %#v ok=%v", got, ok)
		}
		if _, ok := findMembership(ms, tB, groupsync.SourceManual); !ok {
			t.Fatalf("manual other-tenant membership disappeared: %#v", ms)
		}

		if err := replace(s, alice, nil); err != nil {
			t.Fatal(err)
		}
		ms = listMemberships(t, s, alice)
		if len(ms) != 2 {
			t.Fatalf("after empty replace = %#v, want 2 manual rows", ms)
		}
		for _, m := range ms {
			if m.Source != groupsync.SourceManual {
				t.Fatalf("empty replace left a synced row: %#v", m)
			}
		}
	})

	t.Run("rejects invalid targets and grants atomically", func(t *testing.T) {
		s := newFixture(t)
		alice := uid(t, 1)
		tA, tB, personal := tid(t, 10), tid(t, 11), tid(t, 12)
		if err := s.SeedAccount(issuerName, "alice", alice); err != nil {
			t.Fatal(err)
		}
		if err := s.SeedTenant(tA, access.KindGroup); err != nil {
			t.Fatal(err)
		}
		if err := s.SeedTenant(tB, access.KindGroup); err != nil {
			t.Fatal(err)
		}
		if err := s.SeedTenant(personal, access.KindPersonal); err != nil {
			t.Fatal(err)
		}
		validA := groupsync.Grant{TenantID: tA, Role: access.RoleAdmin, ExpiresAt: expires}
		validB := groupsync.Grant{TenantID: tB, Role: access.RoleMember, ExpiresAt: expires}
		if err := replace(s, alice, []groupsync.Grant{validA}); err != nil {
			t.Fatal(err)
		}
		baseline := listMemberships(t, s, alice)

		cases := []struct {
			name   string
			grants []groupsync.Grant
			want   error
		}{
			{"personal target", []groupsync.Grant{validB, {TenantID: personal, Role: access.RoleReader, ExpiresAt: expires}}, groupsync.ErrInvalidTarget},
			{"unknown target", []groupsync.Grant{validB, {TenantID: tid(t, 99), Role: access.RoleReader, ExpiresAt: expires}}, groupsync.ErrInvalidTarget},
			{"owner role", []groupsync.Grant{validB, {TenantID: tid(t, 10), Role: access.RoleOwner, ExpiresAt: expires}}, groupsync.ErrInvalidGrant},
			{"unknown role", []groupsync.Grant{validB, {TenantID: tid(t, 10), Role: access.Role("superuser"), ExpiresAt: expires}}, groupsync.ErrInvalidGrant},
			{"zero expiry", []groupsync.Grant{validB, {TenantID: tid(t, 10), Role: access.RoleReader}}, groupsync.ErrInvalidGrant},
			{"duplicate tenant", []groupsync.Grant{validB, {TenantID: tid(t, 11), Role: access.RoleAdmin, ExpiresAt: expires}}, groupsync.ErrInvalidGrant},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := replace(s, alice, tc.grants)
				if !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
				after := listMemberships(t, s, alice)
				if len(after) != len(baseline) {
					t.Fatalf("failed replace changed memberships: %#v", after)
				}
				got, ok := findMembership(after, tA, groupsync.SourceSynced)
				if !ok || got.Role != validA.Role {
					t.Fatalf("failed replace damaged previous grant: %#v", after)
				}
			})
		}
		if err := replace(s, uid(t, 404), []groupsync.Grant{validA}); !errors.Is(err, groupsync.ErrAccountNotFound) {
			t.Fatalf("unknown user err = %v, want ErrAccountNotFound", err)
		}
		if _, err := func() ([]groupsync.Membership, error) {
			var out []groupsync.Membership
			err := s.InTx(ctx, func(tx groupsync.Tx) error {
				var err error
				out, err = tx.ListMemberships(ctx, uid(t, 404))
				return err
			})
			return out, err
		}(); !errors.Is(err, groupsync.ErrAccountNotFound) {
			t.Fatalf("ListMemberships unknown user err = %v, want ErrAccountNotFound", err)
		}
	})

	t.Run("rolls back every write when the transaction fails", func(t *testing.T) {
		s := newFixture(t)
		alice := uid(t, 1)
		tA := tid(t, 10)
		if err := s.SeedAccount(issuerName, "alice", alice); err != nil {
			t.Fatal(err)
		}
		if err := s.SeedTenant(tA, access.KindGroup); err != nil {
			t.Fatal(err)
		}
		boom := errors.New("boom")
		err := s.InTx(ctx, func(tx groupsync.Tx) error {
			if err := tx.ReplaceSyncedMemberships(ctx, alice, []groupsync.Grant{{TenantID: tA, Role: access.RoleAdmin, ExpiresAt: expires}}); err != nil {
				return err
			}
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatalf("InTx err = %v, want boom", err)
		}
		if ms := listMemberships(t, s, alice); len(ms) != 0 {
			t.Fatalf("failed transaction left rows: %#v", ms)
		}
	})

	t.Run("serializes concurrent replacements without duplicates", func(t *testing.T) {
		s := newFixture(t)
		alice := uid(t, 1)
		tA, tB := tid(t, 10), tid(t, 11)
		if err := s.SeedAccount(issuerName, "alice", alice); err != nil {
			t.Fatal(err)
		}
		for _, id := range []tenant.ID{tA, tB} {
			if err := s.SeedTenant(id, access.KindGroup); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.SeedManual(groupsync.Membership{TenantID: tA, UserID: alice, Role: access.RoleReader, Source: groupsync.SourceManual}); err != nil {
			t.Fatal(err)
		}
		grants := []groupsync.Grant{
			{TenantID: tA, Role: access.RoleAdmin, ExpiresAt: expires},
			{TenantID: tB, Role: access.RoleMember, ExpiresAt: expires},
		}
		var wg sync.WaitGroup
		errs := make(chan error, len(grants))
		for _, g := range grants {
			g := g
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs <- replace(s, alice, []groupsync.Grant{g})
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent replace: %v", err)
			}
		}
		ms := listMemberships(t, s, alice)
		if len(ms) != 2 {
			t.Fatalf("concurrent result = %#v, want 1 manual + 1 synced", ms)
		}
		synced := 0
		for _, m := range ms {
			if m.Source == groupsync.SourceSynced {
				synced++
				if (m.TenantID != tA || m.Role != access.RoleAdmin) && (m.TenantID != tB || m.Role != access.RoleMember) {
					t.Fatalf("concurrent synced row malformed: %#v", m)
				}
			}
		}
		if synced != 1 {
			t.Fatalf("synced rows = %d, want 1 in %#v", synced, ms)
		}
		if _, ok := findMembership(ms, tA, groupsync.SourceManual); !ok {
			t.Fatalf("manual membership lost under concurrency: %#v", ms)
		}
	})
}
