package tenantscope_test

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenantscope"
)

func newGroupSyncTestScoper(t *testing.T, e env, policy provision.Policy, archive tenantscope.ArchiveCheck) *tenantscope.Scoper {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	s, err := tenantscope.New(tenantscope.Config{
		DB:        e.app,
		Policy:    policy,
		GroupSync: true,
		Archive:   archive,
		CursorKey: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func seedGroupSyncMembership(t *testing.T, e env, tid tenant.ID, u access.UserID, role string, expires time.Time) {
	t.Helper()
	if _, err := e.admin.Exec(`
		INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
		VALUES ($1::uuid, $2::uuid, $3, $4::timestamptz)
		ON CONFLICT (tenant_id, user_id) DO UPDATE
		SET role = EXCLUDED.role, expires_at = EXCLUDED.expires_at`,
		tid.String(), u.String(), role, expires.UTC()); err != nil {
		t.Fatal(err)
	}
}

func scopeRole(t *testing.T, sc *tenantscope.Scoper, who string, tid tenant.ID) (access.Role, error) {
	t.Helper()
	var got access.Role
	err := sc.Run(context.Background(), request(ident(who), tid, access.ActionTenantView), func(_ context.Context, s *tenantscope.Scope) error {
		got = s.Role()
		return nil
	})
	return got, err
}

func TestGroupSyncAdmitsSynchronizedRolesAndKeepsManualOnlyWhenDisabled(t *testing.T) {
	e := newEnv(t, 4)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	carol, dave := e.user(t, "carol"), e.user(t, "dave")
	tid := e.group(t, alice)
	e.join(t, tid, bob, access.RoleReader)
	seedGroupSyncMembership(t, e, tid, bob, string(access.RoleAdmin), time.Now().Add(time.Hour))
	seedGroupSyncMembership(t, e, tid, carol, string(access.RoleMember), time.Now().Add(time.Hour))
	seedGroupSyncMembership(t, e, tid, dave, string(access.RoleReader), time.Now().Add(time.Hour))

	ctx := context.Background()
	synced := newGroupSyncTestScoper(t, e, provision.PolicyGroups, tenantscope.GroupArchive)
	manual := newScoper(t, e, provision.PolicyGroups, tenantscope.GroupArchive)

	// Bob has manual reader and synchronized admin: with GroupSync the
	// effective role is admin, without it the manual role stays reader.
	if role, err := scopeRole(t, synced, "bob", tid); err != nil || role != access.RoleAdmin {
		t.Fatalf("bob with GroupSync role = %q, %v; want admin", role, err)
	}
	if role, err := scopeRole(t, manual, "bob", tid); err != nil || role != access.RoleReader {
		t.Fatalf("bob without GroupSync role = %q, %v; want reader", role, err)
	}
	if err := synced.Run(ctx, request(ident("bob"), tid, access.ActionTenantRename), noop); err != nil {
		t.Fatalf("synchronized admin rename refused: %v", err)
	}
	wantRefusal(t, manual.Run(ctx, request(ident("bob"), tid, access.ActionTenantRename), noop), access.ReasonRoleNotPermitted)

	// Synchronized member may write sessions but may not manage the tenant;
	// synchronized reader may only view. Manual mode does not see them at all.
	if role, err := scopeRole(t, synced, "carol", tid); err != nil || role != access.RoleMember {
		t.Fatalf("carol role = %q, %v; want member", role, err)
	}
	if err := synced.Run(ctx, request(ident("carol"), tid, access.ActionSessionCreate), noop); err != nil {
		t.Fatalf("synchronized member create refused: %v", err)
	}
	wantRefusal(t, synced.Run(ctx, request(ident("carol"), tid, access.ActionTenantRename), noop), access.ReasonRoleNotPermitted)
	wantRefusal(t, scopeErr(manual, ident("carol"), tid, access.ActionTenantView), access.ReasonNotMember)
	wantRefusal(t, scopeErr(manual, ident("dave"), tid, access.ActionTenantView), access.ReasonNotMember)

	if role, err := scopeRole(t, synced, "dave", tid); err != nil || role != access.RoleReader {
		t.Fatalf("dave role = %q, %v; want reader", role, err)
	}
	wantRefusal(t, synced.Run(ctx, request(ident("dave"), tid, access.ActionSessionCreate), noop), access.ReasonRoleNotPermitted)

	// Personal policy still uses manual SQL when GroupSync is enabled.
	personal := e.personal(t, alice)
	personalScoper := newGroupSyncTestScoper(t, e, provision.PolicyPersonal, tenantscope.GroupArchive)
	if role, err := scopeRole(t, personalScoper, "alice", personal); err != nil || role != access.RoleOwner {
		t.Fatalf("personal owner with GroupSync role = %q, %v; want owner", role, err)
	}
}

func scopeErr(sc *tenantscope.Scoper, id httpapi.Identity, tid tenant.ID, action access.Action) error {
	return sc.Run(context.Background(), request(id, tid, action), noop)
}

func TestGroupSyncRemovalExpirationRoleChangeAndUnknownRoles(t *testing.T) {
	e := newEnv(t, 4)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	carol, eve := e.user(t, "carol"), e.user(t, "eve")
	tid := e.group(t, alice)
	e.join(t, tid, bob, access.RoleReader)
	seedGroupSyncMembership(t, e, tid, bob, string(access.RoleAdmin), time.Now().Add(time.Hour))
	seedGroupSyncMembership(t, e, tid, carol, string(access.RoleAdmin), time.Now().Add(time.Hour))

	sc := newGroupSyncTestScoper(t, e, provision.PolicyGroups, tenantscope.GroupArchive)
	ctx := context.Background()

	if role, err := scopeRole(t, sc, "bob", tid); err != nil || role != access.RoleAdmin {
		t.Fatalf("initial bob role = %q, %v; want admin", role, err)
	}

	// Synchronized role change is seen on the next request.
	seedGroupSyncMembership(t, e, tid, bob, string(access.RoleMember), time.Now().Add(time.Hour))
	if role, err := scopeRole(t, sc, "bob", tid); err != nil || role != access.RoleMember {
		t.Fatalf("after role change bob role = %q, %v; want member", role, err)
	}
	wantRefusal(t, sc.Run(ctx, request(ident("bob"), tid, access.ActionTenantRename), noop), access.ReasonRoleNotPermitted)
	if err := sc.Run(ctx, request(ident("bob"), tid, access.ActionSessionCreate), noop); err != nil {
		t.Fatalf("synchronized member create refused: %v", err)
	}

	// Removal of the synchronized row keeps the distinct manual reader right.
	if _, err := e.admin.Exec(`DELETE FROM synced_memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, tid.String(), bob.String()); err != nil {
		t.Fatal(err)
	}
	if role, err := scopeRole(t, sc, "bob", tid); err != nil || role != access.RoleReader {
		t.Fatalf("manual fallback role = %q, %v; want reader", role, err)
	}
	wantRefusal(t, sc.Run(ctx, request(ident("bob"), tid, access.ActionSessionCreate), noop), access.ReasonRoleNotPermitted)

	// Removing a synchronized-only member revokes access entirely.
	if _, err := e.admin.Exec(`DELETE FROM synced_memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, tid.String(), carol.String()); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, scopeErr(sc, ident("carol"), tid, access.ActionTenantView), access.ReasonNotMember)

	// Expiration falls back to the manual role, and expires a synchronized-only
	// account without leaving access behind.
	seedGroupSyncMembership(t, e, tid, bob, string(access.RoleAdmin), time.Now().Add(-time.Second))
	seedGroupSyncMembership(t, e, tid, carol, string(access.RoleAdmin), time.Now().Add(-time.Second))
	if role, err := scopeRole(t, sc, "bob", tid); err != nil || role != access.RoleReader {
		t.Fatalf("expired manual fallback role = %q, %v; want reader", role, err)
	}
	wantRefusal(t, scopeErr(sc, ident("carol"), tid, access.ActionTenantView), access.ReasonNotMember)

	// Malformed roles are ignored by the view and never grant a right. The test
	// drops the real constraints only to fabricate corrupt rows.
	if _, err := e.admin.Exec(`ALTER TABLE synced_memberships DROP CONSTRAINT synced_memberships_role_check`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.Exec(`ALTER TABLE memberships DROP CONSTRAINT memberships_role_check`); err != nil {
		t.Fatal(err)
	}
	seedGroupSyncMembership(t, e, tid, bob, "superuser", time.Now().Add(time.Hour))
	if role, err := scopeRole(t, sc, "bob", tid); err != nil || role != access.RoleReader {
		t.Fatalf("malformed synced role granted role = %q, %v; want manual reader", role, err)
	}
	seedGroupSyncMembership(t, e, tid, carol, "owner", time.Now().Add(time.Hour))
	wantRefusal(t, scopeErr(sc, ident("carol"), tid, access.ActionTenantView), access.ReasonNotMember)
	seedGroupSyncMembership(t, e, tid, carol, "superuser", time.Now().Add(time.Hour))
	wantRefusal(t, scopeErr(sc, ident("carol"), tid, access.ActionTenantView), access.ReasonNotMember)
	if _, err := e.admin.Exec(`INSERT INTO memberships (tenant_id, user_id, role) VALUES ($1::uuid, $2::uuid, 'root')`,
		tid.String(), eve.String()); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, scopeErr(sc, ident("eve"), tid, access.ActionTenantView), access.ReasonNotMember)
}

func TestGroupSyncRespectsArchiveAndRereadsAfterLock(t *testing.T) {
	e := newEnv(t, 4)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	tid := e.group(t, alice)
	seedGroupSyncMembership(t, e, tid, bob, string(access.RoleAdmin), time.Now().Add(time.Hour))
	sc := newGroupSyncTestScoper(t, e, provision.PolicyGroups, tenantscope.GroupArchive)
	ctx := context.Background()

	// Archived groups stay viewable but every mutating action is refused.
	e.archive(t, tid)
	if role, err := scopeRole(t, sc, "bob", tid); err != nil || role != access.RoleAdmin {
		t.Fatalf("archived synchronized admin role = %q, %v; want admin", role, err)
	}
	wantRefusal(t, sc.Run(ctx, request(ident("bob"), tid, access.ActionTenantRename), noop), access.ReasonTenantArchived)
	wantRefusal(t, sc.Run(ctx, request(ident("bob"), tid, access.ActionAgentList), noop), access.ReasonTenantArchived)
	e.unarchive(t, tid)
	if err := sc.Run(ctx, request(ident("bob"), tid, access.ActionTenantRename), noop); err != nil {
		t.Fatalf("restored synchronized admin rename refused: %v", err)
	}

	// A synchronized change committed while waiting for the archive lock is
	// observed by the second read, exactly as for manual memberships.
	t.Run("removal during archive lock", func(t *testing.T) {
		sc := newGroupSyncTestScoper(t, e, provision.PolicyGroups, func(ctx context.Context, q tenantscope.Querier, id tenant.ID) (bool, error) {
			if _, err := e.admin.ExecContext(ctx, `DELETE FROM synced_memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, tid.String(), bob.String()); err != nil {
				t.Fatal(err)
			}
			return tenantscope.GroupArchive(ctx, q, id)
		})
		called := false
		err := sc.Run(ctx, request(ident("bob"), tid, access.ActionAgentList), func(context.Context, *tenantscope.Scope) error {
			called = true
			return nil
		})
		wantRefusal(t, err, access.ReasonNotMember)
		if called {
			t.Fatal("removed synchronized member ran in the tenant")
		}
	})

	// Expiry observed by the second read also refuses the request.
	t.Run("expiration during archive lock", func(t *testing.T) {
		seedGroupSyncMembership(t, e, tid, bob, string(access.RoleAdmin), time.Now().Add(time.Hour))
		sc := newGroupSyncTestScoper(t, e, provision.PolicyGroups, func(ctx context.Context, q tenantscope.Querier, id tenant.ID) (bool, error) {
			if _, err := e.admin.ExecContext(ctx, `UPDATE synced_memberships SET expires_at = now() - interval '1 second'
				WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, tid.String(), bob.String()); err != nil {
				t.Fatal(err)
			}
			return tenantscope.GroupArchive(ctx, q, id)
		})
		called := false
		err := sc.Run(ctx, request(ident("bob"), tid, access.ActionAgentList), func(context.Context, *tenantscope.Scope) error {
			called = true
			return nil
		})
		wantRefusal(t, err, access.ReasonNotMember)
		if called {
			t.Fatal("expired synchronized member ran in the tenant")
		}
	})
}

func TestGroupSyncCacheVersionTracksManualAndSynchronizedRights(t *testing.T) {
	e := newEnv(t, 2)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	tid := e.group(t, alice)
	e.join(t, tid, bob, access.RoleReader)
	seedGroupSyncMembership(t, e, tid, bob, string(access.RoleAdmin), time.Now().Add(time.Hour))
	sc := newGroupSyncTestScoper(t, e, provision.PolicyGroups, tenantscope.GroupArchive)
	ctx := context.Background()
	cache, err := tenantscope.NewCache[string](8)
	if err != nil {
		t.Fatal(err)
	}
	read := func() (string, bool) {
		t.Helper()
		var value string
		var ok bool
		if err := sc.Run(ctx, request(ident("bob"), tid, access.ActionSessionList), func(_ context.Context, s *tenantscope.Scope) error {
			value, ok = cache.Get(s, "view")
			return nil
		}); err != nil {
			t.Fatalf("read cache: %v", err)
		}
		return value, ok
	}
	fill := func(value string) {
		t.Helper()
		if err := sc.Run(ctx, request(ident("bob"), tid, access.ActionSessionList), func(_ context.Context, s *tenantscope.Scope) error {
			cache.Set(s, "view", value)
			return nil
		}); err != nil {
			t.Fatalf("fill cache: %v", err)
		}
	}
	wantMiss := func(step string) {
		t.Helper()
		if value, ok := read(); ok {
			t.Fatalf("%s: served %q built under earlier rights", step, value)
		}
	}

	fill("synced admin")
	if value, ok := read(); !ok || value != "synced admin" {
		t.Fatalf("entry lost while rights were unchanged: %q, %v", value, ok)
	}

	// A manual membership change is part of the version even while the
	// synchronized role still dominates the effective role.
	e.setRole(t, tid, bob, access.RoleMember)
	wantMiss("manual role changed")
	fill("manual member with synced admin")

	// A synchronized role change is part of the version too.
	seedGroupSyncMembership(t, e, tid, bob, string(access.RoleMember), time.Now().Add(time.Hour))
	wantMiss("synchronized role changed")
	fill("synced member")

	// Removal of the synchronized grant and readmission both produce a miss;
	// the manual fallback is used while absent.
	if _, err := e.admin.Exec(`DELETE FROM synced_memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, tid.String(), bob.String()); err != nil {
		t.Fatal(err)
	}
	wantMiss("synchronized grant removed")
	fill("manual member only")
	seedGroupSyncMembership(t, e, tid, bob, string(access.RoleAdmin), time.Now().Add(2*time.Hour))
	wantMiss("synchronized grant readmitted")
	fill("synced admin again")

	// Expiration with manual fallback produces a miss, not the old entry.
	seedGroupSyncMembership(t, e, tid, bob, string(access.RoleAdmin), time.Now().Add(-time.Second))
	wantMiss("synchronized grant expired")
	fill("expired to manual reader")

	// The archived state is part of the same version.
	action := access.ActionTenantView
	archiveRead := func() (string, bool) {
		t.Helper()
		var value string
		var ok bool
		if err := sc.Run(ctx, request(ident("bob"), tid, action), func(_ context.Context, s *tenantscope.Scope) error {
			value, ok = cache.Get(s, "archive")
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return value, ok
	}
	if err := sc.Run(ctx, request(ident("bob"), tid, action), func(_ context.Context, s *tenantscope.Scope) error {
		cache.Set(s, "archive", "active")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.archive(t, tid)
	if value, ok := archiveRead(); ok {
		t.Fatalf("archived group served %q from active state", value)
	}
	if err := sc.Run(ctx, request(ident("bob"), tid, action), func(_ context.Context, s *tenantscope.Scope) error {
		cache.Set(s, "archive", "archived")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.unarchive(t, tid)
	if value, ok := archiveRead(); ok {
		t.Fatalf("restored group served %q from archived state", value)
	}

	// A synchronized-only user whose grant expires is refused outright; no
	// cached value is reachable without an admitted scope.
	carol := e.user(t, "carol")
	seedGroupSyncMembership(t, e, tid, carol, string(access.RoleAdmin), time.Now().Add(time.Hour))
	if err := sc.Run(ctx, request(ident("carol"), tid, action), func(_ context.Context, s *tenantscope.Scope) error {
		cache.Set(s, "view", "carol")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	seedGroupSyncMembership(t, e, tid, carol, string(access.RoleAdmin), time.Now().Add(-time.Second))
	wantRefusal(t, sc.Run(ctx, request(ident("carol"), tid, action), noop), access.ReasonNotMember)
}
