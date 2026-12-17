package groupsync_test

import (
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/groupsync"
)

func TestMembershipActiveAtHonoursSourceRoleAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	tA := mustTenant(t, tenantAID)
	alice := mustUser(t, aliceID)

	manual := groupsync.Membership{TenantID: tA, UserID: alice, Role: access.RoleOwner, Source: groupsync.SourceManual}
	if !manual.ActiveAt(now.Add(100 * 365 * 24 * time.Hour)) {
		t.Error("manual membership must not expire")
	}
	if (groupsync.Membership{TenantID: tA, UserID: alice, Role: access.RoleReader, Source: groupsync.Source("other")}).ActiveAt(now) {
		t.Error("unknown source must be inactive")
	}
	if (groupsync.Membership{TenantID: tA, UserID: alice, Role: access.Role("bogus"), Source: groupsync.SourceManual}).ActiveAt(now) {
		t.Error("unknown manual role must be inactive")
	}

	expires := now.Add(time.Minute)
	activeSynced := groupsync.Membership{TenantID: tA, UserID: alice, Role: access.RoleAdmin, Source: groupsync.SourceSynced, ExpiresAt: expires}
	if !activeSynced.ActiveAt(now) {
		t.Error("synced membership before expiry must be active")
	}
	if activeSynced.ActiveAt(expires) {
		t.Error("synced membership at exact expiry must be inactive")
	}
	if activeSynced.ActiveAt(expires.Add(time.Nanosecond)) {
		t.Error("synced membership after expiry must be inactive")
	}
	if (groupsync.Membership{TenantID: tA, UserID: alice, Role: access.RoleAdmin, Source: groupsync.SourceSynced}).ActiveAt(now) {
		t.Error("synced membership without expiry must be inactive")
	}
	if (groupsync.Membership{TenantID: tA, UserID: alice, Role: access.RoleOwner, Source: groupsync.SourceSynced, ExpiresAt: expires}).ActiveAt(now) {
		t.Error("synced owner must be inactive")
	}
}

func TestResolveMembershipChoosesStrongestActiveMembershipForTenantAndUser(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	tA := mustTenant(t, tenantAID)
	tB := mustTenant(t, tenantBID)
	alice := mustUser(t, aliceID)
	bob := mustUser(t, bobID)
	expires := now.Add(time.Minute)

	memberships := []groupsync.Membership{
		{TenantID: tA, UserID: alice, Role: access.RoleReader, Source: groupsync.SourceManual},
		{TenantID: tA, UserID: alice, Role: access.RoleAdmin, Source: groupsync.SourceSynced, ExpiresAt: expires},
		{TenantID: tA, UserID: bob, Role: access.RoleOwner, Source: groupsync.SourceManual},
		{TenantID: tB, UserID: alice, Role: access.RoleOwner, Source: groupsync.SourceManual},
		{TenantID: tA, UserID: alice, Role: access.RoleOwner, Source: groupsync.SourceSynced, ExpiresAt: expires},
	}
	got, ok := groupsync.ResolveMembership(memberships, tA, alice, now)
	if !ok || got.Role != access.RoleAdmin || got.TenantID != tA || got.UserID != alice {
		t.Fatalf("effective = %#v ok=%v, want admin on tenant A for alice", got, ok)
	}
	if got, ok := groupsync.ResolveMembership(memberships, tA, alice, expires); !ok || got.Role != access.RoleReader {
		t.Fatalf("expired effective = %#v ok=%v, want manual reader", got, ok)
	}
	if got, ok := groupsync.ResolveMembership(memberships, tB, alice, now); !ok || got.Role != access.RoleOwner {
		t.Fatalf("other tenant effective = %#v ok=%v, want owner", got, ok)
	}
	if _, ok := groupsync.ResolveMembership(memberships, tB, bob, now); ok {
		t.Fatal("membership of another tenant leaked")
	}
	if _, ok := groupsync.ResolveMembership(nil, tA, alice, now); ok {
		t.Fatal("empty membership list resolved")
	}
}
