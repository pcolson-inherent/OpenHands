package tenantscope_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/groups"
	"github.com/pcolson-inherent/openhands/gateway/internal/groups/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenantscope"
)

// Compile time checks of the interfaces the gateway module connects.
var (
	_ tenantscope.ArchiveCheck = tenantscope.GroupArchive
	_ tenantscope.KagentSource = tenantscope.KagentSourceFunc(nil)
)

// fakeKagent is the kagent grant source. It counts its calls so that the tests
// can show it is not asked for a request already refused.
type fakeKagent struct {
	calls atomic.Int64
	grant access.Kagent
	err   error
}

func (f *fakeKagent) Grant(context.Context, httpapi.Identity, tenant.ID) (access.Kagent, error) {
	f.calls.Add(1)
	return f.grant, f.err
}

// fakeCatalog stands for the kagent catalog behind the route.
type fakeCatalog struct {
	calls atomic.Int64
	enter func() // runs inside the call, before it answers
}

func (f *fakeCatalog) ListAgents(context.Context, httpapi.Identity, tenant.ID) ([]httpapi.Agent, error) {
	f.calls.Add(1)
	if f.enter != nil {
		f.enter()
	}
	return []httpapi.Agent{{ID: "a1", Name: "Agent one"}}, nil
}

// asIdentity authenticates every request as one fixed identity.
type asIdentity httpapi.Identity

func (a asIdentity) Authenticate(*http.Request) (httpapi.Identity, error) {
	return httpapi.Identity(a), nil
}

type ready struct{}

func (ready) Check(context.Context) error { return nil }

func groupScoper(t *testing.T, e env, policy provision.Policy) *tenantscope.Scoper {
	t.Helper()
	return newScoper(t, e, policy, tenantscope.GroupArchive)
}

// route builds the real HTTP handler of the gateway with the scoper as its
// authorizer and the scoper's agent catalog in front of inner.
func route(t *testing.T, sc *tenantscope.Scoper, who string, inner httpapi.Catalog, k tenantscope.KagentSource) http.Handler {
	t.Helper()
	cat, err := sc.Catalog(inner, k)
	if err != nil {
		t.Fatal(err)
	}
	h, err := httpapi.New(httpapi.Deps{
		Authenticator: asIdentity(ident(who)),
		Authorizer:    sc,
		Catalog:       cat,
		Checks:        map[string]httpapi.Checker{"db": ready{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func getAgents(h http.Handler, tid tenant.ID) int {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/tenants/"+tid.String()+"/agents", nil))
	return rec.Code
}

func TestGroupArchiveReadsTheRealGroupLifecycle(t *testing.T) {
	e := newEnv(t, 2)
	alice := e.user(t, "alice")
	tid := e.group(t, alice)
	sc := groupScoper(t, e, provision.PolicyGroups)
	ctx := context.Background()
	agents := request(ident("alice"), tid, access.ActionAgentList)

	if err := sc.Run(ctx, agents, noop); err != nil {
		t.Fatalf("active group refused: %v", err)
	}

	// Archive through the group module itself (issue #8), not through SQL
	// written for the test.
	store, err := pgstore.New(e.admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ArchiveGroup(ctx, tid, groups.Identity{Issuer: testIssuer, Subject: "alice"}, time.Now()); err != nil {
		t.Fatalf("archive through the group module: %v", err)
	}

	if err := sc.Authorize(ctx, ident("alice"), tid); err != nil {
		t.Fatalf("tenant.view must still allow an archived group: %v", err)
	}
	for _, a := range []access.Action{access.ActionAgentList, access.ActionAgentUse, access.ActionSessionCreate, access.ActionSessionList, access.ActionTenantRename} {
		called := false
		err := sc.Run(ctx, request(ident("alice"), tid, a), func(context.Context, *tenantscope.Scope) error { called = true; return nil })
		wantRefusal(t, err, access.ReasonTenantArchived)
		if called {
			t.Errorf("%s ran in an archived group", a)
		}
	}

	e.unarchive(t, tid)
	if err := sc.Run(ctx, agents, noop); err != nil {
		t.Fatalf("a restored group stays refused: %v", err)
	}
}

func TestGroupArchiveFailsClosedOnAnUnreadableState(t *testing.T) {
	e := newEnv(t, 2)
	alice := e.user(t, "alice")
	group, personal := e.group(t, alice), e.personal(t, alice)
	missing, _ := tenant.Parse("22222222-2222-4222-8222-222222222222")

	tx, err := e.app.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	ctx := context.Background()

	if archived, err := tenantscope.GroupArchive(ctx, tx, group); err != nil || archived {
		t.Fatalf("active group: archived=%v err=%v", archived, err)
	}
	// An unknown state is an error, never "active".
	for name, tid := range map[string]tenant.ID{"unknown tenant": missing, "personal tenant": personal} {
		if archived, err := tenantscope.GroupArchive(ctx, tx, tid); err == nil || archived {
			t.Errorf("%s: want an error, got archived=%v err=%v", name, archived, err)
		}
	}
}

func TestAgentRouteRefusesAnArchivedGroupEvenWhenTenantViewAllows(t *testing.T) {
	e := newEnv(t, 4)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	e.user(t, "carol") // not a member
	tid := e.group(t, alice)
	e.join(t, tid, bob, access.RoleMember)
	sc := groupScoper(t, e, provision.PolicyGroups)
	ctx := context.Background()

	inner, kagent := &fakeCatalog{}, &fakeKagent{grant: kagentWrite}
	as := func(who string) http.Handler { return route(t, sc, who, inner, kagent) }

	if got := getAgents(as("alice"), tid); got != http.StatusOK {
		t.Fatalf("active group, owner: want 200, got %d", got)
	}
	if got := getAgents(as("bob"), tid); got != http.StatusOK {
		t.Fatalf("active group, member: want 200, got %d", got)
	}

	e.archive(t, tid)
	inner.calls.Store(0)
	kagent.calls.Store(0)

	for _, who := range []string{"alice", "bob"} {
		if err := sc.Authorize(ctx, ident(who), tid); err != nil {
			t.Fatalf("%s: tenant.view must allow the archived group: %v", who, err)
		}
		if got := getAgents(as(who), tid); got != http.StatusForbidden {
			t.Errorf("%s: archived group, want 403, got %d", who, got)
		}
	}
	if inner.calls.Load() != 0 {
		t.Error("kagent catalog was reached for an archived group")
	}
	if kagent.calls.Load() != 0 {
		t.Error("kagent was asked about a request the gateway already refused")
	}

	// An archived group is refused as forbidden even when kagent is down: the
	// outcome does not depend on a dependency that has nothing to add.
	down := &fakeKagent{err: errors.New("kagent down")}
	if got := getAgents(route(t, sc, "alice", inner, down), tid); got != http.StatusForbidden {
		t.Errorf("archived group with kagent down: want 403, got %d", got)
	}

	e.unarchive(t, tid)
	if got := getAgents(as("alice"), tid); got != http.StatusOK {
		t.Fatalf("restored group: want 200, got %d", got)
	}
}

func TestAgentRouteFailsClosedWithoutKagentOrMembership(t *testing.T) {
	e := newEnv(t, 4)
	alice := e.user(t, "alice")
	e.user(t, "carol")
	tid := e.group(t, alice)
	sc := groupScoper(t, e, provision.PolicyGroups)
	inner := &fakeCatalog{}

	tests := []struct {
		name   string
		who    string
		kagent *fakeKagent
		want   int
		asked  bool // kagent consulted
	}{
		{"kagent down", "alice", &fakeKagent{err: errors.New("down")}, http.StatusServiceUnavailable, true},
		{"kagent answers nothing usable", "alice", &fakeKagent{}, http.StatusServiceUnavailable, true},
		{"kagent grants no access", "alice", &fakeKagent{grant: access.Kagent{Level: access.KagentNoAccess}}, http.StatusForbidden, true},
		{"non member never reaches kagent", "carol", &fakeKagent{grant: kagentWrite}, http.StatusForbidden, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			inner.calls.Store(0)
			got := getAgents(route(t, sc, tc.who, inner, tc.kagent), tid)
			if got != tc.want {
				t.Errorf("want %d, got %d", tc.want, got)
			}
			if inner.calls.Load() != 0 {
				t.Error("the catalog was reached")
			}
			if asked := tc.kagent.calls.Load() > 0; asked != tc.asked {
				t.Errorf("kagent consulted = %v, want %v", asked, tc.asked)
			}
		})
	}

	if _, err := sc.Catalog(nil, &fakeKagent{}); err == nil {
		t.Error("Catalog accepted a nil catalog")
	}
	if _, err := sc.Catalog(inner, nil); err == nil {
		t.Error("Catalog accepted a nil kagent source")
	}
}

func TestPersonalPolicyExposesNoGroup(t *testing.T) {
	e := newEnv(t, 4)
	roles := map[string]access.Role{"owner": access.RoleOwner, "admin": access.RoleAdmin, "member": access.RoleMember, "reader": access.RoleReader}
	owner := e.user(t, "owner")
	e.user(t, "outsider")
	personal := e.personal(t, owner)
	active, archived := e.group(t, owner), e.group(t, owner)
	for name, role := range roles {
		if name == "owner" {
			continue
		}
		u := e.user(t, name)
		e.join(t, active, u, role)
		e.join(t, archived, u, role)
	}
	e.archive(t, archived)

	var checks atomic.Int64
	counting := func(ctx context.Context, q tenantscope.Querier, tid tenant.ID) (bool, error) {
		checks.Add(1)
		return tenantscope.GroupArchive(ctx, q, tid)
	}
	sc := newScoper(t, e, provision.PolicyPersonal, counting)
	inner, kagent := &fakeCatalog{}, &fakeKagent{grant: kagentWrite}
	ctx := context.Background()

	for name := range roles {
		for _, g := range []tenant.ID{active, archived} {
			if err := sc.Authorize(ctx, ident(name), g); !errors.Is(err, httpapi.ErrForbidden) {
				t.Errorf("%s: Authorize reached a group in personal mode: %v", name, err)
			}
			if got := getAgents(route(t, sc, name, inner, kagent), g); got != http.StatusForbidden {
				t.Errorf("%s: agents route reached a group in personal mode: %d", name, got)
			}
			for _, a := range []access.Action{access.ActionTenantView, access.ActionAgentList, access.ActionSessionCreate, access.ActionMembershipLeave} {
				wantRefusal(t, sc.Run(ctx, request(ident(name), g, a), noop), tenantscope.ReasonPolicyExcluded)
			}
		}
	}
	if inner.calls.Load() != 0 || kagent.calls.Load() != 0 || checks.Load() != 0 {
		t.Errorf("a group was consulted in personal mode: catalog=%d kagent=%d archive=%d",
			inner.calls.Load(), kagent.calls.Load(), checks.Load())
	}

	// A stranger gets the answer it gets for a tenant that does not exist.
	wantRefusal(t, sc.Run(ctx, request(ident("outsider"), active, access.ActionTenantView), noop), access.ReasonNotMember)

	// The owner's personal tenant is reachable under the very same scoper.
	if got := getAgents(route(t, sc, "owner", inner, kagent), personal); got != http.StatusOK {
		t.Errorf("personal tenant in personal mode: want 200, got %d", got)
	}
	var kept int
	if err := e.admin.QueryRow(`SELECT count(*) FROM tenants WHERE kind = 'group'`).Scan(&kept); err != nil || kept != 2 {
		t.Fatalf("personal mode must keep the groups in the database: %d, %v", kept, err)
	}
}

// The archived state is read under a share lock of the tenant row, in the
// transaction of the request. An archive cannot commit between the check and
// the end of the request, and a request cannot start on a group whose archive
// is in flight without waiting for its outcome.
func TestArchiveCheckIsTransactional(t *testing.T) {
	e := newEnv(t, 4)
	alice := e.user(t, "alice")
	tid := e.group(t, alice)
	sc := groupScoper(t, e, provision.PolicyGroups)
	ctx := context.Background()

	t.Run("an open request holds off the archive", func(t *testing.T) {
		inside, release := make(chan struct{}), make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- sc.Run(ctx, request(ident("alice"), tid, access.ActionAgentList), func(context.Context, *tenantscope.Scope) error {
				close(inside)
				<-release
				return nil
			})
		}()
		select {
		case <-inside:
		case err := <-done:
			t.Fatalf("request ended early: %v", err)
		case <-time.After(30 * time.Second):
			t.Fatal("request never started")
		}

		tx, err := e.admin.Begin()
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(`SET LOCAL lock_timeout = '300ms'`)
		if err == nil {
			_, err = tx.Exec(`UPDATE tenants SET archived_at = now(), updated_at = now() WHERE id = $1::uuid`, tid.String())
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			t.Errorf("the archive must wait for the open request (lock_not_available), got %v", err)
		}
		_ = tx.Rollback()

		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		e.archive(t, tid) // the request is over: the archive goes through
		e.unarchive(t, tid)
	})

	t.Run("a request waits for an archive in flight and is then refused", func(t *testing.T) {
		tx, err := e.admin.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`UPDATE tenants SET archived_at = now(), updated_at = now() WHERE id = $1::uuid`, tid.String()); err != nil {
			t.Fatal(err)
		}

		done := make(chan error, 1)
		go func() {
			done <- sc.Run(ctx, request(ident("alice"), tid, access.ActionAgentList), noop)
		}()
		select {
		case err := <-done:
			t.Fatalf("the request did not wait for the archive in flight: %v", err)
		case <-time.After(400 * time.Millisecond):
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			wantRefusal(t, err, access.ReasonTenantArchived)
		case <-time.After(30 * time.Second):
			t.Fatal("the request never resumed")
		}
		e.unarchive(t, tid)
	})

	t.Run("the catalog call runs under the same lock", func(t *testing.T) {
		var lockErr error
		inner := &fakeCatalog{enter: func() {
			tx, err := e.admin.Begin()
			if err != nil {
				lockErr = err
				return
			}
			defer tx.Rollback()
			if _, err := tx.Exec(`SET LOCAL lock_timeout = '300ms'`); err != nil {
				lockErr = err
				return
			}
			_, lockErr = tx.Exec(`UPDATE tenants SET archived_at = now() WHERE id = $1::uuid`, tid.String())
		}}
		if got := getAgents(route(t, sc, "alice", inner, &fakeKagent{grant: kagentWrite}), tid); got != http.StatusOK {
			t.Fatalf("want 200, got %d", got)
		}
		var pgErr *pgconn.PgError
		if !errors.As(lockErr, &pgErr) || pgErr.Code != "55P03" {
			t.Errorf("an archive committed while the catalog answered: %v", lockErr)
		}
	})
}

func TestCacheNeverServesRightsOfAPreviousMembership(t *testing.T) {
	e := newEnv(t, 4)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	tid := e.group(t, alice)
	e.join(t, tid, bob, access.RoleMember)
	sc := groupScoper(t, e, provision.PolicyGroups)
	ctx := context.Background()

	cache, err := tenantscope.NewCache[string](8)
	if err != nil {
		t.Fatal(err)
	}
	action := access.ActionSessionList // tenant.view once the group is archived
	read := func(who string) (string, bool) {
		t.Helper()
		var v string
		var ok bool
		err := sc.Run(ctx, request(ident(who), tid, action), func(_ context.Context, s *tenantscope.Scope) error {
			v, ok = cache.Get(s, "view")
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", who, err)
		}
		return v, ok
	}
	fill := func(who, value string) {
		t.Helper()
		if err := sc.Run(ctx, request(ident(who), tid, action), func(_ context.Context, s *tenantscope.Scope) error {
			cache.Set(s, "view", value)
			return nil
		}); err != nil {
			t.Fatalf("%s: %v", who, err)
		}
	}
	wantMiss := func(step string) {
		t.Helper()
		if v, ok := read("bob"); ok {
			t.Fatalf("%s: bob was served %q built under an earlier membership", step, v)
		}
	}

	fill("alice", "alice's view")
	fill("bob", "bob as member")
	if v, ok := read("bob"); !ok || v != "bob as member" {
		t.Fatalf("bob lost his own entry while nothing changed: %q %v", v, ok)
	}

	// Removal then readmission with a lower role. Nothing touched the cache in
	// between, so only the readmission can tell the entry is stale.
	e.remove(t, tid, bob)
	wantRefusal(t, sc.Run(ctx, request(ident("bob"), tid, access.ActionSessionList), noop), access.ReasonNotMember)
	e.join(t, tid, bob, access.RoleReader)
	wantMiss("readmitted as reader")

	// Readmission with the very same role is still a new membership.
	fill("bob", "bob as reader")
	e.remove(t, tid, bob)
	e.join(t, tid, bob, access.RoleReader)
	wantMiss("readmitted with the same role")

	// Demotion, then promotion back to the role of the entry, with no request
	// in between: the entry predates the round trip.
	e.setRole(t, tid, bob, access.RoleMember)
	fill("bob", "bob as member again")
	e.setRole(t, tid, bob, access.RoleReader)
	e.setRole(t, tid, bob, access.RoleMember)
	wantMiss("demoted then promoted back")

	// A change that does not involve bob leaves his entries and alice's alone.
	fill("bob", "bob, third time")
	e.setRole(t, tid, alice, access.RoleOwner) // alice's own row, a no-op change for bob
	if v, ok := read("bob"); !ok || v != "bob, third time" {
		t.Errorf("a change to another account purged bob's entry: %q %v", v, ok)
	}

	// The archive state is part of what an entry was built under.
	action = access.ActionTenantView
	e.archive(t, tid)
	wantMiss("group archived")
	fill("bob", "bob in the archived group")
	e.unarchive(t, tid)
	wantMiss("group restored")
}

// The same share lock means a membership change of a group (which advances
// tenants.lock_version in a deferred trigger, migration 0001) cannot commit
// while a request of that group is in flight. A request therefore never runs on
// a membership that was removed or demoted under its feet, and a cache entry
// can never be written by such a stale request.
func TestMembershipChangeWaitsForRequestsInFlight(t *testing.T) {
	e := newEnv(t, 4)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	tid := e.group(t, alice)
	e.join(t, tid, bob, access.RoleMember)
	sc := groupScoper(t, e, provision.PolicyGroups)
	ctx := context.Background()

	inside, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- sc.Run(ctx, request(ident("bob"), tid, access.ActionSessionList), func(context.Context, *tenantscope.Scope) error {
			close(inside)
			<-release
			return nil
		})
	}()
	select {
	case <-inside:
	case err := <-done:
		t.Fatalf("request ended early: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("request never started")
	}

	tx, err := e.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(`SET LOCAL lock_timeout = '300ms'`)
	if err == nil {
		_, err = tx.Exec(`UPDATE memberships SET role = 'reader' WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, tid.String(), bob.String())
	}
	if err == nil {
		err = tx.Commit() // the deferred membership trigger runs here
	}
	_ = tx.Rollback()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Errorf("the demotion must wait for the request in flight, got %v", err)
	}

	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	e.setRole(t, tid, bob, access.RoleReader) // the request is over: it goes through
	wantRefusal(t, sc.Run(ctx, request(ident("bob"), tid, access.ActionSessionCreate), noop), access.ReasonRoleNotPermitted)
}

func TestCacheDropsEntriesOfReplacedMembershipsToFreeCapacity(t *testing.T) {
	e := newEnv(t, 2)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	tid := e.group(t, alice)
	e.join(t, tid, bob, access.RoleMember)
	sc := groupScoper(t, e, provision.PolicyGroups)
	cache, err := tenantscope.NewCache[string](2)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	set := func(who, key string) {
		t.Helper()
		if err := sc.Run(ctx, request(ident(who), tid, access.ActionSessionList), func(_ context.Context, s *tenantscope.Scope) error {
			cache.Set(s, key, who)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	has := func(who, key string) bool {
		t.Helper()
		var ok bool
		if err := sc.Run(ctx, request(ident(who), tid, access.ActionSessionList), func(_ context.Context, s *tenantscope.Scope) error {
			_, ok = cache.Get(s, key)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return ok
	}

	set("alice", "a")
	set("bob", "old")
	e.setRole(t, tid, bob, access.RoleReader)
	set("bob", "new") // two entries are allowed: the stale one of bob must go, not alice's

	if !has("alice", "a") {
		t.Error("a stale entry of bob evicted alice's live entry")
	}
	if !has("bob", "new") {
		t.Error("bob's entry for his current membership is missing")
	}
}

func TestRemovalBeforeArchiveLockPreventsCatalogAccess(t *testing.T) {
	e := newEnv(t, 4)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	tid := e.group(t, alice)
	e.join(t, tid, bob, access.RoleMember)
	sc := newScoper(t, e, provision.PolicyGroups, func(ctx context.Context, q tenantscope.Querier, id tenant.ID) (bool, error) {
		// Commit a removal after the preliminary membership read, before FOR SHARE.
		if _, err := e.admin.ExecContext(ctx, "DELETE FROM memberships WHERE tenant_id=$1 AND user_id=$2", tid.String(), bob.String()); err != nil {
			t.Fatal(err)
		}
		return tenantscope.GroupArchive(ctx, q, id)
	})
	inner, k := &fakeCatalog{}, &fakeKagent{grant: kagentWrite}
	cat, err := sc.Catalog(inner, k)
	if err != nil {
		t.Fatal(err)
	}
	_, err = cat.ListAgents(context.Background(), ident("bob"), tid)
	if !errors.Is(err, httpapi.ErrForbidden) || k.calls.Load() != 0 || inner.calls.Load() != 0 {
		t.Fatalf("removed member: err=%v grants=%d calls=%d", err, k.calls.Load(), inner.calls.Load())
	}
}

func TestAgentRouteBoundsTimeHoldingGroupLock(t *testing.T) {
	e := newEnv(t, 4)
	tid := e.group(t, e.user(t, "alice"))
	sc := groupScoper(t, e, provision.PolicyGroups)
	source := tenantscope.KagentSourceFunc(func(ctx context.Context, _ httpapi.Identity, _ tenant.ID) (access.Kagent, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 10*time.Second {
			t.Error("grant lookup can block group changes indefinitely")
		}
		return kagentWrite, nil
	})
	if got := getAgents(route(t, sc, "alice", &fakeCatalog{}, source), tid); got != 200 {
		t.Fatalf("status = %d", got)
	}
}
