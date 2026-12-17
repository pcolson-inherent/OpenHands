package provision_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision/provisiontest"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

const issuer = "https://keycloak.example.test/realms/canvas"

func alice() provision.Identity {
	return provision.Identity{Issuer: issuer, Subject: "sub-alice", Groups: []string{"/team-b", "/team-a", "/team-a", ""}}
}

func newProvisioner(t *testing.T, s provision.Store, p provision.Policy, opts ...provision.Option) *provision.Provisioner {
	t.Helper()
	pr, err := provision.New(s, p, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return pr
}

func mustProvision(t *testing.T, pr *provision.Provisioner, id provision.Identity) provision.Result {
	t.Helper()
	res, err := pr.Provision(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func counts(m *provisiontest.Memory) (int, int) { return m.Counts() }

func TestPersonalPolicyCreatesAccountAndOnePersonalTenant(t *testing.T) {
	m := provisiontest.NewMemory()
	res := mustProvision(t, newProvisioner(t, m, provision.PolicyPersonal), alice())

	if res.AccountID == "" || !res.HasPersonalTenant() {
		t.Fatalf("result = %v, want an account and a personal tenant", res)
	}
	if a, p := counts(m); a != 1 || p != 1 {
		t.Errorf("accounts/personal tenants = %d/%d, want 1/1", a, p)
	}
	if res.Groups != nil {
		t.Errorf("personal policy exposed groups %v", res.Groups)
	}
}

func TestRepeatedLoginReturnsTheSameSpace(t *testing.T) {
	m := provisiontest.NewMemory()
	pr := newProvisioner(t, m, provision.PolicyPersonal)
	first := mustProvision(t, pr, alice())
	second := mustProvision(t, pr, alice())

	if !reflect.DeepEqual(first, second) {
		t.Errorf("second login = %v, want %v", second, first)
	}
	if a, p := counts(m); a != 1 || p != 1 {
		t.Errorf("accounts/personal tenants = %d/%d, want 1/1", a, p)
	}
}

func TestAnotherSubjectOrIssuerNeverJoinsAnAccount(t *testing.T) {
	m := provisiontest.NewMemory()
	pr := newProvisioner(t, m, provision.PolicyPersonal)
	victim := mustProvision(t, pr, alice())

	otherSubject := alice()
	otherSubject.Subject = "sub-mallory"
	otherIssuer := alice()
	otherIssuer.Issuer = "https://other.example.test/realms/canvas"

	for name, id := range map[string]provision.Identity{"other subject": otherSubject, "other issuer": otherIssuer} {
		res := mustProvision(t, pr, id)
		if res.AccountID == victim.AccountID || res.PersonalTenant == victim.PersonalTenant {
			t.Errorf("%s joined the account or private space of another identity: %v", name, res)
		}
	}
	if a, p := counts(m); a != 3 || p != 3 {
		t.Errorf("accounts/personal tenants = %d/%d, want 3/3", a, p)
	}
}

func TestGroupsPolicyCreatesNoPersonalSpace(t *testing.T) {
	m := provisiontest.NewMemory()
	res := mustProvision(t, newProvisioner(t, m, provision.PolicyGroups), alice())

	if res.HasPersonalTenant() {
		t.Errorf("groups policy returned personal tenant %s", res.PersonalTenant)
	}
	if a, p := counts(m); a != 1 || p != 0 {
		t.Errorf("accounts/personal tenants = %d/%d, want 1/0", a, p)
	}
	if want := []string{"/team-a", "/team-b"}; !reflect.DeepEqual(res.Groups, want) {
		t.Errorf("groups = %v, want %v (sorted, deduplicated, no empty)", res.Groups, want)
	}
}

func TestBothPolicyGivesPersonalSpaceAndGroups(t *testing.T) {
	m := provisiontest.NewMemory()
	res := mustProvision(t, newProvisioner(t, m, provision.PolicyBoth), alice())

	if !res.HasPersonalTenant() || len(res.Groups) != 2 {
		t.Errorf("result = %v, want personal tenant and 2 groups", res)
	}
	if _, p := counts(m); p != 1 {
		t.Errorf("personal tenants = %d, want 1", p)
	}
}

func TestSwitchingPolicyNeverDestroysNorDuplicatesASpace(t *testing.T) {
	m := provisiontest.NewMemory()
	id := alice()

	groupsOnly := mustProvision(t, newProvisioner(t, m, provision.PolicyGroups), id)
	both := mustProvision(t, newProvisioner(t, m, provision.PolicyBoth), id)
	back := mustProvision(t, newProvisioner(t, m, provision.PolicyGroups), id)
	again := mustProvision(t, newProvisioner(t, m, provision.PolicyPersonal), id)

	if groupsOnly.HasPersonalTenant() || back.HasPersonalTenant() {
		t.Error("groups policy reported a personal tenant")
	}
	if !both.HasPersonalTenant() || again.PersonalTenant != both.PersonalTenant {
		t.Errorf("personal tenant changed: %s then %s", both.PersonalTenant, again.PersonalTenant)
	}
	if a, p := counts(m); a != 1 || p != 1 {
		t.Errorf("accounts/personal tenants = %d/%d, want 1/1 (kept, not deleted)", a, p)
	}
}

func TestConcurrentLoginsOfOneIdentityGiveOneSpace(t *testing.T) {
	stores := map[string]*provisiontest.Memory{
		"serializable transactions": provisiontest.NewMemory(),
		"per-operation atomicity":   provisiontest.NewLooseMemory(),
	}
	for name, m := range stores {
		t.Run(name, func(t *testing.T) {
			pr := newProvisioner(t, m, provision.PolicyBoth)
			const n = 64
			results := make([]provision.Result, n)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					res, err := pr.Provision(context.Background(), alice())
					if err != nil {
						t.Error(err)
					}
					results[i] = res
				}()
			}
			close(start)
			wg.Wait()

			for i := 1; i < n; i++ {
				if !reflect.DeepEqual(results[i], results[0]) {
					t.Fatalf("login %d = %v, login 0 = %v", i, results[i], results[0])
				}
			}
			if a, p := counts(m); a != 1 || p != 1 {
				t.Errorf("accounts/personal tenants = %d/%d, want 1/1", a, p)
			}
		})
	}
}

func TestConcurrentLoginsOfDifferentIdentitiesStayIsolated(t *testing.T) {
	m := provisiontest.NewMemory()
	pr := newProvisioner(t, m, provision.PolicyPersonal)
	const n = 40
	results := make([]provision.Result, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := provision.Identity{Issuer: issuer, Subject: fmt.Sprintf("sub-%d", i)}
			res, err := pr.Provision(context.Background(), id)
			if err != nil {
				t.Error(err)
			}
			results[i] = res
		}()
	}
	wg.Wait()

	seenA, seenT := map[provision.AccountID]bool{}, map[tenant.ID]bool{}
	for _, r := range results {
		seenA[r.AccountID], seenT[r.PersonalTenant] = true, true
	}
	if len(seenA) != n || len(seenT) != n {
		t.Errorf("distinct accounts/tenants = %d/%d, want %d/%d", len(seenA), len(seenT), n, n)
	}
}

// retrying makes the first `failures` transactions run in full and then lose
// the commit, as a serializable database does.
type retrying struct {
	provision.Store
	failures int32
	calls    atomic.Int32
}

func (r *retrying) InTx(ctx context.Context, fn func(provision.Tx) error) error {
	if r.calls.Add(1) <= r.failures {
		return r.Store.InTx(ctx, func(tx provision.Tx) error {
			if err := fn(tx); err != nil {
				return err
			}
			return provision.ErrRetry
		})
	}
	return r.Store.InTx(ctx, fn)
}

func TestConflictsAreRetriedAndBounded(t *testing.T) {
	t.Run("recovers", func(t *testing.T) {
		m := provisiontest.NewMemory()
		pr := newProvisioner(t, &retrying{Store: m, failures: 2}, provision.PolicyPersonal)
		res := mustProvision(t, pr, alice())
		if !res.HasPersonalTenant() {
			t.Fatalf("no personal tenant after retries: %v", res)
		}
		if a, p := counts(m); a != 1 || p != 1 {
			t.Errorf("accounts/personal tenants = %d/%d, want 1/1", a, p)
		}
	})
	t.Run("gives up and fails closed", func(t *testing.T) {
		m := provisiontest.NewMemory()
		store := &retrying{Store: m, failures: 1000}
		res, err := newProvisioner(t, store, provision.PolicyPersonal).Provision(context.Background(), alice())
		if !errors.Is(err, provision.ErrUnavailable) || !errors.Is(err, provision.ErrRetry) {
			t.Fatalf("err = %v, want ErrUnavailable wrapping ErrRetry", err)
		}
		if res.AccountID != "" {
			t.Errorf("a result leaked with the error: %v", res)
		}
		if got := store.calls.Load(); got < 2 || got > 10 {
			t.Errorf("transaction ran %d times, want a small bound", got)
		}
		if a, p := counts(m); a != 0 || p != 0 {
			t.Errorf("accounts/personal tenants = %d/%d, want nothing committed", a, p)
		}
	})
}

// failingTenant fails the personal tenant step after the account was written.
type failingTenant struct{ provision.Store }

func (f failingTenant) InTx(ctx context.Context, fn func(provision.Tx) error) error {
	return f.Store.InTx(ctx, func(tx provision.Tx) error { return fn(brokenTx{tx}) })
}

type brokenTx struct{ provision.Tx }

func (brokenTx) EnsurePersonalTenant(context.Context, provision.AccountID, tenant.ID) (tenant.ID, error) {
	return tenant.ID{}, errors.New("disk full")
}

func TestAccountAndTenantAreCreatedInOneTransaction(t *testing.T) {
	m := provisiontest.NewMemory()
	_, err := newProvisioner(t, failingTenant{m}, provision.PolicyPersonal).Provision(context.Background(), alice())

	if !errors.Is(err, provision.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
	if a, p := counts(m); a != 0 || p != 0 {
		t.Errorf("accounts/personal tenants = %d/%d, want a full rollback", a, p)
	}
}

type countingStore struct {
	provision.Store
	calls atomic.Int32
}

func (c *countingStore) InTx(ctx context.Context, fn func(provision.Tx) error) error {
	c.calls.Add(1)
	return c.Store.InTx(ctx, fn)
}

func TestUnusableIdentityIsRefusedBeforeTheStore(t *testing.T) {
	cases := map[string]provision.Identity{
		"no issuer":          {Subject: "s"},
		"no subject":         {Issuer: issuer},
		"blank subject":      {Issuer: issuer, Subject: " \t"},
		"control in subject": {Issuer: issuer, Subject: "a\x00b"},
		"newline in issuer":  {Issuer: issuer + "\n", Subject: "s"},
		"invalid utf-8":      {Issuer: issuer, Subject: "a\xffb"},
		"subject too long":   {Issuer: issuer, Subject: strings.Repeat("s", 256)},
		"issuer too long":    {Issuer: strings.Repeat("i", 2049), Subject: "s"},
	}
	for name, id := range cases {
		t.Run(name, func(t *testing.T) {
			store := &countingStore{Store: provisiontest.NewMemory()}
			_, err := newProvisioner(t, store, provision.PolicyPersonal).Provision(context.Background(), id)
			if !errors.Is(err, provision.ErrInvalidIdentity) {
				t.Errorf("err = %v, want ErrInvalidIdentity", err)
			}
			if store.calls.Load() != 0 {
				t.Error("the store was called for an unusable identity")
			}
		})
	}
}

func TestPolicyAndStoreAreRequired(t *testing.T) {
	for _, bad := range []string{"", "PERSONAL", "all", "personal,groups", " groups"} {
		if _, err := provision.ParsePolicy(bad); !errors.Is(err, provision.ErrInvalidPolicy) {
			t.Errorf("ParsePolicy(%q) err = %v, want ErrInvalidPolicy", bad, err)
		}
	}
	for _, good := range []provision.Policy{provision.PolicyPersonal, provision.PolicyGroups, provision.PolicyBoth} {
		if p, err := provision.ParsePolicy(string(good)); err != nil || p != good {
			t.Errorf("ParsePolicy(%q) = %q, %v", good, p, err)
		}
	}
	if _, err := provision.New(provisiontest.NewMemory(), ""); !errors.Is(err, provision.ErrInvalidPolicy) {
		t.Errorf("New with the zero policy err = %v, want ErrInvalidPolicy", err)
	}
	if _, err := provision.New(nil, provision.PolicyPersonal); err == nil {
		t.Error("New accepted a nil store")
	}
}

func TestIDsAreRandomCanonicalAndNotDerivedFromClaims(t *testing.T) {
	m := provisiontest.NewMemory()
	pr := newProvisioner(t, m, provision.PolicyPersonal)
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		res := mustProvision(t, pr, provision.Identity{Issuer: issuer, Subject: fmt.Sprintf("u%d", i)})
		if _, err := tenant.Parse(string(res.AccountID)); err != nil {
			t.Fatalf("account id %q is not canonical: %v", res.AccountID, err)
		}
		if seen[string(res.AccountID)] || seen[res.PersonalTenant.String()] {
			t.Fatal("an id was reused")
		}
		seen[string(res.AccountID)], seen[res.PersonalTenant.String()] = true, true
	}

	// The same claims on a fresh store must not give the same ids.
	a := mustProvision(t, newProvisioner(t, provisiontest.NewMemory(), provision.PolicyPersonal), alice())
	b := mustProvision(t, newProvisioner(t, provisiontest.NewMemory(), provision.PolicyPersonal), alice())
	if a.PersonalTenant == b.PersonalTenant || a.AccountID == b.AccountID {
		t.Error("ids are a function of the claims")
	}
}

func TestBadGeneratedIDFailsClosed(t *testing.T) {
	for name, gen := range map[string]provision.IDGenerator{
		"not a uuid":  func() (string, error) { return "tenant-1", nil },
		"nil uuid":    func() (string, error) { return "00000000-0000-0000-0000-000000000000", nil },
		"upper case":  func() (string, error) { return "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", nil },
		"rng failure": func() (string, error) { return "", errors.New("no entropy") },
	} {
		t.Run(name, func(t *testing.T) {
			m := provisiontest.NewMemory()
			_, err := newProvisioner(t, m, provision.PolicyPersonal, provision.WithIDGenerator(gen)).Provision(context.Background(), alice())
			if !errors.Is(err, provision.ErrUnavailable) {
				t.Errorf("err = %v, want ErrUnavailable", err)
			}
			if a, p := counts(m); a != 0 || p != 0 {
				t.Errorf("accounts/personal tenants = %d/%d, want 0/0", a, p)
			}
		})
	}
}

func TestCanceledContextTouchesNothing(t *testing.T) {
	store := &countingStore{Store: provisiontest.NewMemory()}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := newProvisioner(t, store, provision.PolicyPersonal).Provision(ctx, alice())

	if !errors.Is(err, provision.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want ErrUnavailable wrapping context.Canceled", err)
	}
	if store.calls.Load() != 0 {
		t.Error("the store was called with a canceled context")
	}
}
