package groupsync_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync/groupsynctest"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

const (
	issuer      = "https://sso.example/realms/openhands"
	otherIssuer = "https://other.example/realms/openhands"

	tenantAID = "11111111-1111-4111-8111-111111111111"
	tenantBID = "22222222-2222-4222-8222-222222222222"
	tenantCID = "33333333-3333-4333-8333-333333333333"

	aliceID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	bobID   = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	carolID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
)

func mustTenant(t testing.TB, s string) tenant.ID {
	t.Helper()
	id, err := tenant.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustUser(t testing.TB, s string) access.UserID {
	t.Helper()
	id, err := access.ParseUserID(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

type fixture struct {
	t     *testing.T
	store *groupsynctest.Memory
	tA    tenant.ID
	tB    tenant.ID
	tC    tenant.ID
	alice access.UserID
	bob   access.UserID
	carol access.UserID
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	f := fixture{
		t: t, store: groupsynctest.NewMemory(),
		tA: mustTenant(t, tenantAID), tB: mustTenant(t, tenantBID), tC: mustTenant(t, tenantCID),
		alice: mustUser(t, aliceID), bob: mustUser(t, bobID), carol: mustUser(t, carolID),
	}
	for _, id := range []tenant.ID{f.tA, f.tB} {
		if err := f.store.SeedTenant(id, access.KindGroup); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.store.SeedAccount(issuer, "alice", f.alice); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SeedAccount(issuer, "bob", f.bob); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SeedAccount(otherIssuer, "carol", f.carol); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f fixture) mappings(t *testing.T, entries ...groupsync.Mapping) *groupsync.MappingTable {
	t.Helper()
	table, err := groupsync.NewMappingTable(entries...)
	if err != nil {
		t.Fatal(err)
	}
	return table
}

func (f fixture) engine(t *testing.T, table *groupsync.MappingTable, clock func() time.Time, maxValidity time.Duration) *groupsync.Engine {
	t.Helper()
	e, err := groupsync.NewEngine(f.store, table, groupsync.Options{Now: clock, MaxValidity: maxValidity})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (f fixture) list(t *testing.T, user access.UserID) []groupsync.Membership {
	t.Helper()
	var out []groupsync.Membership
	err := f.store.InTx(context.Background(), func(tx groupsync.Tx) error {
		var err error
		out, err = tx.ListMemberships(context.Background(), user)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func claimGroups(iss, sub string, groups ...string) groupsync.VerifiedClaims {
	return groupsync.VerifiedClaims{Issuer: iss, Subject: sub, Groups: groups}
}

func TestReconcileGrantsMappedGroupsAndIgnoresUnknown(t *testing.T) {
	f := newFixture(t)
	t1 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	table := f.mappings(t,
		groupsync.Mapping{Issuer: issuer, GroupID: "platform-admins", TenantID: f.tA, MaxRole: access.RoleAdmin},
		groupsync.Mapping{Issuer: issuer, GroupID: "platform-readers", TenantID: f.tB, MaxRole: access.RoleReader},
	)
	e := f.engine(t, table, func() time.Time { return t1 }, 0)

	res, err := e.Reconcile(context.Background(), claimGroups(issuer, "alice", "platform-admins", "unknown", "platform-readers", "platform-admins"))
	if err != nil {
		t.Fatal(err)
	}
	if res.UserID != f.alice {
		t.Fatalf("user = %s, want %s", res.UserID, f.alice)
	}
	wantExpiry := t1.Add(groupsync.DefaultMaxValidity)
	if len(res.Grants) != 2 {
		t.Fatalf("grants = %#v, want 2", res.Grants)
	}
	if res.Grants[0].TenantID != f.tA || res.Grants[0].Role != access.RoleAdmin || !res.Grants[0].ExpiresAt.Equal(wantExpiry) {
		t.Errorf("first grant = %#v", res.Grants[0])
	}
	if res.Grants[1].TenantID != f.tB || res.Grants[1].Role != access.RoleReader || !res.Grants[1].ExpiresAt.Equal(wantExpiry) {
		t.Errorf("second grant = %#v", res.Grants[1])
	}

	memberships := f.list(t, f.alice)
	if len(memberships) != 2 {
		t.Fatalf("memberships = %#v, want 2", memberships)
	}
	for _, m := range memberships {
		if m.Source != groupsync.SourceSynced || !m.ExpiresAt.Equal(wantExpiry) {
			t.Errorf("membership = %#v, want synced grant expiring at %s", m, wantExpiry)
		}
	}

	res, err = e.Reconcile(context.Background(), claimGroups(issuer, "bob", "unknown", "another-unknown"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Grants) != 0 {
		t.Fatalf("unknown groups produced grants: %#v", res.Grants)
	}
	if got := f.list(t, f.bob); len(got) != 0 {
		t.Fatalf("unknown groups produced memberships: %#v", got)
	}

	res, err = e.Reconcile(context.Background(), claimGroups(otherIssuer, "carol", "platform-admins"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Grants) != 0 {
		t.Fatalf("group mapped for another issuer produced grants: %#v", res.Grants)
	}
	if got := f.list(t, f.carol); len(got) != 0 {
		t.Fatalf("group mapped for another issuer produced memberships: %#v", got)
	}
}

func TestReconcileIsIdempotentAndRenewsExpiry(t *testing.T) {
	f := newFixture(t)
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	table := f.mappings(t, groupsync.Mapping{Issuer: issuer, GroupID: "team", TenantID: f.tA, MaxRole: access.RoleMember})
	e := f.engine(t, table, func() time.Time { return now }, 0)
	claims := claimGroups(issuer, "alice", "team")

	first, err := e.Reconcile(context.Background(), claims)
	if err != nil {
		t.Fatal(err)
	}
	firstExpiry := first.Grants[0].ExpiresAt
	now = now.Add(5 * time.Minute)
	second, err := e.Reconcile(context.Background(), claims)
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Grants) != 1 || !second.Grants[0].ExpiresAt.Equal(firstExpiry.Add(5*time.Minute)) {
		t.Fatalf("renewal grant = %#v, want expiry %s", second.Grants, firstExpiry.Add(5*time.Minute))
	}
	memberships := f.list(t, f.alice)
	if len(memberships) != 1 {
		t.Fatalf("repeated sync duplicated memberships: %#v", memberships)
	}
	if !memberships[0].ExpiresAt.Equal(firstExpiry.Add(5 * time.Minute)) {
		t.Errorf("renewed expiry = %s, want %s", memberships[0].ExpiresAt, firstExpiry.Add(5*time.Minute))
	}
}

func TestReconcileKeepsStrongestRoleForSharedTenantAndRevokesRemovedGroup(t *testing.T) {
	f := newFixture(t)
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	table := f.mappings(t,
		groupsync.Mapping{Issuer: issuer, GroupID: "admins", TenantID: f.tA, MaxRole: access.RoleAdmin},
		groupsync.Mapping{Issuer: issuer, GroupID: "readers", TenantID: f.tA, MaxRole: access.RoleReader},
	)
	e := f.engine(t, table, func() time.Time { return now }, 0)

	res, err := e.Reconcile(context.Background(), claimGroups(issuer, "alice", "admins", "readers"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Grants) != 1 || res.Grants[0].Role != access.RoleAdmin {
		t.Fatalf("shared tenant grants = %#v, want admin only", res.Grants)
	}

	res, err = e.Reconcile(context.Background(), claimGroups(issuer, "alice", "readers"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Grants) != 1 || res.Grants[0].Role != access.RoleReader {
		t.Fatalf("downgraded grant = %#v, want reader", res.Grants)
	}

	res, err = e.Reconcile(context.Background(), claimGroups(issuer, "alice", "removed"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Grants) != 0 {
		t.Fatalf("removed group grants = %#v, want none", res.Grants)
	}
	if got := f.list(t, f.alice); len(got) != 0 {
		t.Fatalf("removed group left memberships: %#v", got)
	}
}

func TestRemovedGroupRevokesSyncedRightsWithoutTouchingManualMemberships(t *testing.T) {
	f := newFixture(t)
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	table := f.mappings(t, groupsync.Mapping{Issuer: issuer, GroupID: "team", TenantID: f.tA, MaxRole: access.RoleAdmin})
	e := f.engine(t, table, func() time.Time { return now }, 0)

	manualA := groupsync.Membership{TenantID: f.tA, UserID: f.alice, Role: access.RoleReader, Source: groupsync.SourceManual}
	manualB := groupsync.Membership{TenantID: f.tB, UserID: f.alice, Role: access.RoleOwner, Source: groupsync.SourceManual}
	for _, m := range []groupsync.Membership{manualA, manualB} {
		if err := f.store.SeedManual(m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Reconcile(context.Background(), claimGroups(issuer, "alice", "team")); err != nil {
		t.Fatal(err)
	}
	resolved, ok := groupsync.ResolveMembership(f.list(t, f.alice), f.tA, f.alice, now)
	if !ok || resolved.Role != access.RoleAdmin {
		t.Fatalf("effective role before removal = %#v ok=%v, want synced admin", resolved, ok)
	}

	now = now.Add(time.Minute)
	if _, err := e.Reconcile(context.Background(), claimGroups(issuer, "alice", "team-removed")); err != nil {
		t.Fatal(err)
	}
	memberships := f.list(t, f.alice)
	if len(memberships) != 2 {
		t.Fatalf("memberships after removal = %#v, want the two manual rows", memberships)
	}
	for _, m := range memberships {
		if m.Source != groupsync.SourceManual {
			t.Errorf("synced membership survived removal: %#v", m)
		}
	}
	resolved, ok = groupsync.ResolveMembership(memberships, f.tA, f.alice, now)
	if !ok || resolved.Role != access.RoleReader {
		t.Fatalf("manual membership was changed: %#v ok=%v", resolved, ok)
	}
	resolvedB, ok := groupsync.ResolveMembership(memberships, f.tB, f.alice, now)
	if !ok || resolvedB.Role != access.RoleOwner {
		t.Fatalf("distinct manual membership was changed: %#v ok=%v", resolvedB, ok)
	}
}

func TestSyncedMembershipExpiresAndRenewalRestoresIt(t *testing.T) {
	f := newFixture(t)
	start := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	now := start
	table := f.mappings(t, groupsync.Mapping{Issuer: issuer, GroupID: "team", TenantID: f.tA, MaxRole: access.RoleAdmin})
	e := f.engine(t, table, func() time.Time { return now }, groupsync.DefaultMaxValidity)
	if err := f.store.SeedManual(groupsync.Membership{
		TenantID: f.tA, UserID: f.alice, Role: access.RoleReader, Source: groupsync.SourceManual,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Reconcile(context.Background(), claimGroups(issuer, "alice", "team")); err != nil {
		t.Fatal(err)
	}

	before := start.Add(groupsync.DefaultMaxValidity - time.Nanosecond)
	if got, ok := groupsync.ResolveMembership(f.list(t, f.alice), f.tA, f.alice, before); !ok || got.Role != access.RoleAdmin {
		t.Fatalf("before expiry = %#v ok=%v, want admin", got, ok)
	}
	atBoundary := start.Add(groupsync.DefaultMaxValidity)
	if got, ok := groupsync.ResolveMembership(f.list(t, f.alice), f.tA, f.alice, atBoundary); !ok || got.Role != access.RoleReader {
		t.Fatalf("at expiry = %#v ok=%v, want manual reader after synced expiry", got, ok)
	}

	now = atBoundary.Add(time.Minute)
	if _, err := e.Reconcile(context.Background(), claimGroups(issuer, "alice", "team")); err != nil {
		t.Fatal(err)
	}
	if got, ok := groupsync.ResolveMembership(f.list(t, f.alice), f.tA, f.alice, now); !ok || got.Role != access.RoleAdmin {
		t.Fatalf("after renewal = %#v ok=%v, want renewed admin", got, ok)
	}

	if _, err := e.Reconcile(context.Background(), claimGroups(issuer, "alice", "gone")); err != nil {
		t.Fatal(err)
	}
	if got, ok := groupsync.ResolveMembership(f.list(t, f.alice), f.tA, f.alice, now); !ok || got.Role != access.RoleReader {
		t.Fatalf("after revocation = %#v ok=%v, want manual reader", got, ok)
	}
}

func TestReconcileRefusesInvalidClaimsAndUnknownAccounts(t *testing.T) {
	f := newFixture(t)
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	table := f.mappings(t, groupsync.Mapping{Issuer: issuer, GroupID: "team", TenantID: f.tA, MaxRole: access.RoleMember})
	e := f.engine(t, table, func() time.Time { return now }, 0)
	if _, err := e.Reconcile(context.Background(), claimGroups(issuer, "alice", "team")); err != nil {
		t.Fatal(err)
	}
	before := f.list(t, f.alice)

	for name, claims := range map[string]groupsync.VerifiedClaims{
		"blank issuer":  claimGroups(" ", "alice", "team"),
		"blank subject": claimGroups(issuer, "\t", "team"),
		"empty subject": claimGroups(issuer, "", "team"),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := e.Reconcile(context.Background(), claims)
			if !errors.Is(err, groupsync.ErrInvalidClaims) {
				t.Fatalf("err = %v, want ErrInvalidClaims", err)
			}
		})
	}
	after := f.list(t, f.alice)
	if len(after) != len(before) || after[0] != before[0] {
		t.Fatalf("invalid claims changed memberships: before=%#v after=%#v", before, after)
	}

	if _, err := e.Reconcile(context.Background(), claimGroups(issuer, "nobody", "team")); !errors.Is(err, groupsync.ErrAccountNotFound) {
		t.Fatalf("unknown account err = %v, want ErrAccountNotFound", err)
	}
}

type failingStore struct{ cause error }

func (s failingStore) InTx(context.Context, func(groupsync.Tx) error) error { return s.cause }

type retryOnceStore struct {
	delegate *groupsynctest.Memory
	attempts int
}

func (s *retryOnceStore) InTx(ctx context.Context, fn func(groupsync.Tx) error) error {
	s.attempts++
	if s.attempts == 1 {
		return groupsync.ErrRetry
	}
	return s.delegate.InTx(ctx, fn)
}

func TestReconcileCollapsesStoreOutagesAndRetriesConflicts(t *testing.T) {
	f := newFixture(t)
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	table := f.mappings(t, groupsync.Mapping{Issuer: issuer, GroupID: "team", TenantID: f.tA, MaxRole: access.RoleMember})
	secret := errors.New("postgres password=hunter2")
	e, err := groupsync.NewEngine(failingStore{cause: secret}, table, groupsync.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.Reconcile(context.Background(), claimGroups(issuer, "alice", "team"))
	if !errors.Is(err, groupsync.ErrUnavailable) {
		t.Fatalf("outage err = %v, want ErrUnavailable", err)
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("outage leaked store cause: %v", err)
	}
	if !errors.Is(err, secret) {
		t.Errorf("outage lost the underlying cause: %v", err)
	}

	retry := &retryOnceStore{delegate: f.store}
	e, err = groupsync.NewEngine(retry, table, groupsync.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Reconcile(context.Background(), claimGroups(issuer, "alice", "team")); err != nil {
		t.Fatalf("retryable conflict failed: %v", err)
	}
	if retry.attempts != 2 {
		t.Fatalf("attempts = %d, want 2", retry.attempts)
	}
}

func TestNewEngineValidation(t *testing.T) {
	f := newFixture(t)
	table := f.mappings(t)

	for name, tc := range map[string]struct {
		store groupsync.Store
		table *groupsync.MappingTable
		max   time.Duration
	}{
		"nil store":       {nil, table, 0},
		"nil mappings":    {f.store, nil, 0},
		"negative expiry": {f.store, table, -time.Second},
		"above ceiling":   {f.store, table, groupsync.MaxValidityCap + time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := groupsync.NewEngine(tc.store, tc.table, groupsync.Options{MaxValidity: tc.max}); err == nil {
				t.Fatal("NewEngine accepted invalid configuration")
			}
		})
	}
	if _, err := groupsync.NewEngine(f.store, table, groupsync.Options{MaxValidity: 5 * time.Minute}); err != nil {
		t.Fatalf("shorter validity refused: %v", err)
	}
	if groupsync.DefaultMaxValidity != groupsync.MaxValidityCap {
		t.Fatalf("DefaultMaxValidity=%s MaxValidityCap=%s", groupsync.DefaultMaxValidity, groupsync.MaxValidityCap)
	}
}

func TestVerifiedClaimsRedactIdentityData(t *testing.T) {
	claims := groupsync.VerifiedClaims{Issuer: "https://idp.example/realm", Subject: "alice-sub", Groups: []string{"secret-group"}}
	for _, rendered := range []string{claims.String(), claims.GoString(), strings.TrimSpace(strings.Join([]string{claims.String(), claims.GoString()}, " "))} {
		if strings.Contains(rendered, "idp.example") || strings.Contains(rendered, "alice-sub") || strings.Contains(rendered, "secret-group") {
			t.Fatalf("claims leaked through %q", rendered)
		}
	}
}
