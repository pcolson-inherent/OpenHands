package pgstore_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/groups"
	"github.com/pcolson-inherent/openhands/gateway/internal/groups/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Synchronized (OIDC group) memberships are only honored when the store is
// built with WithEffectiveMemberships. All fixtures use far-away expiries so
// the tests never depend on wall-clock timing; expiry is simulated by moving
// expires_at into the past.
var (
	activeExpiry = time.Now().UTC().Add(24 * time.Hour)
	pastExpiry   = time.Now().UTC().Add(-time.Hour)
)

type syncWorld struct {
	db      *sql.DB
	store   *pgstore.Store
	groupA  tenant.ID
	groupB  tenant.ID
	groupC  tenant.ID // archived
	persona tenant.ID
}

// newSyncWorld seeds three group tenants and one personal tenant:
//
//	groupA  alice owner (manual)      created baseTime
//	groupB  alice owner (manual)      created +1m
//	groupC  alice owner, archived     created +2m
func newSyncWorld(t *testing.T) *syncWorld {
	t.Helper()
	db := openSyncDB(t)
	for userID, subject := range map[string]string{
		aliceUserID: "alice", bobUserID: "bob", carolUserID: "carol", daveUserID: "dave", eveUserID: "eve",
	} {
		seedAccount(t, db, userID, subject)
	}
	w := &syncWorld{
		db:      db,
		groupA:  mustTenantID(t, groupAID),
		groupB:  mustTenantID(t, groupBID),
		groupC:  mustTenantID(t, groupCID),
		persona: mustTenantID(t, personalAID),
	}
	archived := baseTime.Add(3 * time.Minute)
	seedGroup(t, db, w.groupA, "Platform", baseTime, baseTime, nil, map[string]string{aliceUserID: "owner"})
	seedGroup(t, db, w.groupB, "Other", baseTime.Add(time.Minute), baseTime, nil, map[string]string{aliceUserID: "owner"})
	seedGroup(t, db, w.groupC, "Legacy", baseTime.Add(2*time.Minute), baseTime, &archived, map[string]string{aliceUserID: "owner"})
	seedPersonal(t, db, w.persona, aliceUserID)

	store, err := pgstore.New(db, pgstore.WithEffectiveMemberships())
	if err != nil {
		t.Fatal(err)
	}
	w.store = store
	return w
}

func (w *syncWorld) expireSynced(t *testing.T, group tenant.ID, userID string) {
	t.Helper()
	if _, err := w.db.Exec(`
		UPDATE synced_memberships SET expires_at = now() - interval '1 second'
		WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, group.String(), userID); err != nil {
		t.Fatal(err)
	}
}

func listIDs(t *testing.T, store *pgstore.Store, who groups.Identity) []groups.GroupMembership {
	t.Helper()
	items, err := store.ListGroupsForMember(context.Background(), who)
	if err != nil {
		t.Fatalf("ListGroupsForMember(%s): %v", who.Subject, err)
	}
	return items
}

func TestStoreIgnoresSynchronizedMembershipsWithoutOption(t *testing.T) {
	w := newSyncWorld(t)
	seedSynced(t, w.db, w.groupA, bobUserID, "admin", activeExpiry)
	manualOnly, err := pgstore.New(w.db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if items, err := manualOnly.ListGroupsForMember(ctx, bobIdentity); err != nil || len(items) != 0 {
		t.Fatalf("manual-only list = %+v, %v; want empty", items, err)
	}
	if _, _, err := manualOnly.GetGroupForMember(ctx, w.groupA, bobIdentity); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("manual-only get error = %v, want ErrNotFound", err)
	}
	if _, err := manualOnly.UpdateGroupName(ctx, w.groupA, bobIdentity, "Nope", laterTime); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("manual-only rename error = %v, want ErrNotFound", err)
	}
	assertGroupRow(t, w.db, w.groupA, "Platform", baseTime, false)
}

func TestManualOnlyStoreDoesNotRequireMigration0011(t *testing.T) {
	db := openDB(t) // 0001 + 0002 only
	seedAccount(t, db, aliceUserID, "alice")
	groupA := mustTenantID(t, groupAID)
	seedGroup(t, db, groupA, "Platform", baseTime, baseTime, nil, map[string]string{aliceUserID: "owner"})
	store, err := pgstore.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if items, err := store.ListGroupsForMember(ctx, aliceIdentity); err != nil || len(items) != 1 || items[0].Role != groups.RoleOwner {
		t.Fatalf("list = %+v, %v", items, err)
	}
	if _, role, err := store.GetGroupForMember(ctx, groupA, aliceIdentity); err != nil || role != groups.RoleOwner {
		t.Fatalf("get role = %q, %v", role, err)
	}
	if _, err := store.UpdateGroupName(ctx, groupA, aliceIdentity, "Renamed", laterTime); err != nil {
		t.Fatalf("rename: %v", err)
	}
}

func TestNewRejectsNilOption(t *testing.T) {
	db := newDatabase(t, 1)
	if _, err := pgstore.New(db, nil); err == nil {
		t.Fatal("New accepted a nil option")
	}
}

func TestEffectiveMembershipsFailClosedWithoutMigration0011(t *testing.T) {
	db := openDB(t) // 0011 deliberately absent
	seedAccount(t, db, aliceUserID, "alice")
	groupA := mustTenantID(t, groupAID)
	seedGroup(t, db, groupA, "Platform", baseTime, baseTime, nil, map[string]string{aliceUserID: "owner"})
	store, err := pgstore.New(db, pgstore.WithEffectiveMemberships())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	assertOutage := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s succeeded without effective_memberships", name)
		}
		for _, domain := range []error{groups.ErrNotFound, groups.ErrForbidden, groups.ErrArchived} {
			if errors.Is(err, domain) {
				t.Fatalf("%s returned domain error %v, want an outage error", name, err)
			}
		}
	}
	_, err = store.ListGroupsForMember(ctx, aliceIdentity)
	assertOutage("list", err)
	_, _, err = store.GetGroupForMember(ctx, groupA, aliceIdentity)
	assertOutage("get", err)
	_, err = store.UpdateGroupName(ctx, groupA, aliceIdentity, "Renamed", laterTime)
	assertOutage("rename", err)
	_, err = store.ArchiveGroup(ctx, groupA, aliceIdentity, laterTime)
	assertOutage("archive", err)
	assertGroupRow(t, db, groupA, "Platform", baseTime, false)
}

func TestEffectiveListAndGetUseStrongestActiveRole(t *testing.T) {
	w := newSyncWorld(t)
	addMembership(t, w.db, w.groupA, carolUserID, "reader")
	addMembership(t, w.db, w.groupA, daveUserID, "admin")
	seedSynced(t, w.db, w.groupA, bobUserID, "admin", activeExpiry)
	seedSynced(t, w.db, w.groupA, carolUserID, "admin", activeExpiry)
	seedSynced(t, w.db, w.groupA, daveUserID, "reader", activeExpiry)
	seedSynced(t, w.db, w.groupA, eveUserID, "member", pastExpiry)
	seedSynced(t, w.db, w.groupC, bobUserID, "reader", activeExpiry)
	ctx := context.Background()

	for _, tc := range []struct {
		who  groups.Identity
		want groups.Role
	}{
		{bobIdentity, groups.RoleAdmin},   // synced only
		{carolIdentity, groups.RoleAdmin}, // manual reader + synced admin
		{daveIdentity, groups.RoleAdmin},  // manual admin + synced reader
		{aliceIdentity, groups.RoleOwner}, // manual owner
	} {
		_, role, err := w.store.GetGroupForMember(ctx, w.groupA, tc.who)
		if err != nil || role != tc.want {
			t.Fatalf("get %s = %q, %v; want %q", tc.who.Subject, role, err, tc.want)
		}
	}

	// One row per group, archived groups included, personal tenant never.
	items := listIDs(t, w.store, bobIdentity)
	if len(items) != 2 || items[0].Group.ID != w.groupA || items[0].Role != groups.RoleAdmin ||
		items[1].Group.ID != w.groupC || items[1].Role != groups.RoleReader || !items[1].Group.Archived() {
		t.Fatalf("bob list = %+v, want groupA admin then archived groupC reader", items)
	}
	items = listIDs(t, w.store, carolIdentity)
	if len(items) != 1 || items[0].Group.ID != w.groupA || items[0].Role != groups.RoleAdmin {
		t.Fatalf("carol list = %+v, want one admin row", items)
	}
	items = listIDs(t, w.store, aliceIdentity)
	if len(items) != 3 {
		t.Fatalf("alice list = %+v, want the three group tenants", items)
	}
	for _, item := range items {
		if item.Group.ID == w.persona || item.Group.Kind != groups.KindGroup || item.Role != groups.RoleOwner {
			t.Fatalf("alice list leaked or mis-roled %+v", item)
		}
	}

	// Expired synchronized membership grants nothing; no cross-tenant access.
	if items := listIDs(t, w.store, eveIdentity); len(items) != 0 {
		t.Fatalf("expired synced list = %+v, want empty", items)
	}
	if _, _, err := w.store.GetGroupForMember(ctx, w.groupA, eveIdentity); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("expired synced get error = %v, want ErrNotFound", err)
	}
	if _, _, err := w.store.GetGroupForMember(ctx, w.groupB, bobIdentity); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("cross-tenant get error = %v, want ErrNotFound", err)
	}
	if _, _, err := w.store.GetGroupForMember(ctx, w.persona, aliceIdentity); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("personal tenant get error = %v, want ErrNotFound", err)
	}
	if _, _, err := w.store.GetGroupForMember(ctx, w.groupA, ghostIdentity); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("unprovisioned get error = %v, want ErrNotFound", err)
	}
}

func TestEffectiveRolesFollowExpiryAndRevocation(t *testing.T) {
	w := newSyncWorld(t)
	addMembership(t, w.db, w.groupA, carolUserID, "member")
	seedSynced(t, w.db, w.groupA, bobUserID, "admin", activeExpiry)
	seedSynced(t, w.db, w.groupA, carolUserID, "admin", activeExpiry)
	ctx := context.Background()

	if _, err := w.store.UpdateGroupName(ctx, w.groupA, bobIdentity, "By synced admin", laterTime); err != nil {
		t.Fatalf("synced admin rename: %v", err)
	}

	// Expiry removes a synced-only user entirely...
	w.expireSynced(t, w.groupA, bobUserID)
	if _, err := w.store.UpdateGroupName(ctx, w.groupA, bobIdentity, "After expiry", lastTime); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("rename after expiry error = %v, want ErrNotFound", err)
	}
	if _, _, err := w.store.GetGroupForMember(ctx, w.groupA, bobIdentity); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("get after expiry error = %v, want ErrNotFound", err)
	}
	if items := listIDs(t, w.store, bobIdentity); len(items) != 0 {
		t.Fatalf("list after expiry = %+v, want empty", items)
	}

	// ...but never erases a distinct manual membership.
	w.expireSynced(t, w.groupA, carolUserID)
	if _, role, err := w.store.GetGroupForMember(ctx, w.groupA, carolIdentity); err != nil || role != groups.RoleMember {
		t.Fatalf("manual role after synced expiry = %q, %v; want member", role, err)
	}
	if _, err := w.store.UpdateGroupName(ctx, w.groupA, carolIdentity, "Denied", lastTime); !errors.Is(err, groups.ErrForbidden) {
		t.Fatalf("rename after synced expiry error = %v, want ErrForbidden", err)
	}

	// Revocation by deletion behaves the same, and a renewal restores access.
	if _, err := w.db.Exec(`DELETE FROM synced_memberships`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.store.GetGroupForMember(ctx, w.groupA, bobIdentity); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("get after revocation error = %v, want ErrNotFound", err)
	}
	seedSynced(t, w.db, w.groupA, bobUserID, "reader", activeExpiry)
	if _, role, err := w.store.GetGroupForMember(ctx, w.groupA, bobIdentity); err != nil || role != groups.RoleReader {
		t.Fatalf("get after renewal = %q, %v; want reader", role, err)
	}
	assertGroupRow(t, w.db, w.groupA, "By synced admin", laterTime, false)
}

func TestEffectiveRenameAndArchiveRights(t *testing.T) {
	w := newSyncWorld(t)
	addMembership(t, w.db, w.groupA, eveUserID, "member")
	seedSynced(t, w.db, w.groupA, bobUserID, "admin", activeExpiry)
	seedSynced(t, w.db, w.groupA, carolUserID, "member", activeExpiry)
	seedSynced(t, w.db, w.groupA, daveUserID, "reader", activeExpiry)
	seedSynced(t, w.db, w.groupA, eveUserID, "admin", activeExpiry) // manual member + synced admin
	ctx := context.Background()

	for _, who := range []groups.Identity{carolIdentity, daveIdentity} {
		if _, err := w.store.UpdateGroupName(ctx, w.groupA, who, "Denied", laterTime); !errors.Is(err, groups.ErrForbidden) {
			t.Fatalf("%s rename error = %v, want ErrForbidden", who.Subject, err)
		}
	}
	if _, err := w.store.UpdateGroupName(ctx, w.groupA, bobIdentity, "Synced admin", laterTime); err != nil {
		t.Fatalf("synced admin rename: %v", err)
	}
	if _, err := w.store.UpdateGroupName(ctx, w.groupA, eveIdentity, "Mixed admin", laterTime); err != nil {
		t.Fatalf("manual member + synced admin rename: %v", err)
	}

	// Archive stays manual-owner only: no synchronized or mixed role may do it.
	for _, who := range []groups.Identity{bobIdentity, carolIdentity, daveIdentity, eveIdentity} {
		if _, err := w.store.ArchiveGroup(ctx, w.groupA, who, laterTime); !errors.Is(err, groups.ErrForbidden) {
			t.Fatalf("%s archive error = %v, want ErrForbidden", who.Subject, err)
		}
	}
	assertGroupRow(t, w.db, w.groupA, "Mixed admin", laterTime, false)

	// A synchronized role cannot touch another tenant.
	if _, err := w.store.UpdateGroupName(ctx, w.groupB, bobIdentity, "Hacked", laterTime); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("cross-tenant rename error = %v, want ErrNotFound", err)
	}
	if _, err := w.store.ArchiveGroup(ctx, w.groupB, bobIdentity, laterTime); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("cross-tenant archive error = %v, want ErrNotFound", err)
	}
	assertGroupRow(t, w.db, w.groupB, "Other", baseTime, false)

	// The manual owner archives; a repeat is idempotent; renames then conflict.
	archived, err := w.store.ArchiveGroup(ctx, w.groupA, aliceIdentity, lastTime)
	if err != nil || archived.ArchivedAt == nil || !archived.ArchivedAt.Equal(lastTime) {
		t.Fatalf("owner archive = %+v, %v", archived, err)
	}
	if again, err := w.store.ArchiveGroup(ctx, w.groupA, aliceIdentity, lastTime.Add(time.Hour)); err != nil || !again.ArchivedAt.Equal(lastTime) {
		t.Fatalf("repeat archive = %+v, %v", again, err)
	}
	if _, err := w.store.UpdateGroupName(ctx, w.groupA, bobIdentity, "Late", laterTime); !errors.Is(err, groups.ErrArchived) {
		t.Fatalf("synced admin rename on archived group error = %v, want ErrArchived", err)
	}
	if _, err := w.store.UpdateGroupName(ctx, w.groupA, daveIdentity, "Late", laterTime); !errors.Is(err, groups.ErrForbidden) {
		t.Fatalf("synced reader rename on archived group error = %v, want ErrForbidden", err)
	}
}

func TestEffectiveArchiveIgnoresExpiredSynchronizedOnlyUser(t *testing.T) {
	w := newSyncWorld(t)
	seedSynced(t, w.db, w.groupA, bobUserID, "admin", pastExpiry)
	ctx := context.Background()

	if _, err := w.store.ArchiveGroup(ctx, w.groupA, bobIdentity, laterTime); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("expired synced archive error = %v, want ErrNotFound", err)
	}
	assertGroupRow(t, w.db, w.groupA, "Platform", baseTime, false)
}

func TestEffectiveRenameWaitsForSynchronizedWriter(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  string
		wantErr error
	}{
		{"demotion", `UPDATE synced_memberships SET role = 'reader' WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, groups.ErrForbidden},
		{"revocation", `DELETE FROM synced_memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, groups.ErrNotFound},
		{"expiry", `UPDATE synced_memberships SET expires_at = now() - interval '1 second' WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, groups.ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newSyncWorld(t)
			seedSynced(t, w.db, w.groupA, bobUserID, "admin", activeExpiry)
			ctx := context.Background()

			blocker, err := w.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback() }()
			// The 0011 trigger takes the tenant row lock, like any writer.
			if _, err := blocker.ExecContext(ctx, tc.change, w.groupA.String(), bobUserID); err != nil {
				t.Fatal(err)
			}

			result := make(chan error, 1)
			go func() {
				callCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				_, err := w.store.UpdateGroupName(callCtx, w.groupA, bobIdentity, "Hacked", laterTime)
				result <- err
			}()
			waitForLockWaiters(t, w.db, 1, 20*time.Second)
			if err := blocker.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := <-result; !errors.Is(err, tc.wantErr) {
				t.Fatalf("rename after %s error = %v, want %v", tc.name, err, tc.wantErr)
			}
			assertGroupRow(t, w.db, w.groupA, "Platform", baseTime, false)
		})
	}
}

func TestSynchronizedWriterWaitsForInFlightRename(t *testing.T) {
	w := newSyncWorld(t)
	addMembership(t, w.db, w.groupA, eveUserID, "member")
	seedSynced(t, w.db, w.groupA, eveUserID, "admin", activeExpiry)
	ctx := context.Background()

	// Hold eve's manual membership so the rename pauses after taking the
	// tenant lock and before it can decide.
	blocker, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback() }()
	var dummy int
	if err := blocker.QueryRowContext(ctx, `
		SELECT 1 FROM memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid FOR UPDATE`,
		w.groupA.String(), eveUserID).Scan(&dummy); err != nil {
		t.Fatal(err)
	}

	renamed := make(chan error, 1)
	go func() {
		callCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := w.store.UpdateGroupName(callCtx, w.groupA, eveIdentity, "In flight", laterTime)
		renamed <- err
	}()
	waitForLockWaiters(t, w.db, 1, 20*time.Second)

	revoked := make(chan error, 1)
	go func() {
		callCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := w.db.ExecContext(callCtx, `DELETE FROM synced_memberships WHERE tenant_id = $1::uuid`, w.groupA.String())
		revoked <- err
	}()
	// The revocation must queue behind the rename's tenant lock.
	waitForLockWaiters(t, w.db, 2, 20*time.Second)

	if err := blocker.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-renamed; err != nil {
		t.Fatalf("in-flight rename: %v", err)
	}
	if err := <-revoked; err != nil {
		t.Fatalf("revocation: %v", err)
	}
	assertGroupRow(t, w.db, w.groupA, "In flight", laterTime, false)
}

func TestGroupServiceWithEffectiveMembershipsOverRealPostgres(t *testing.T) {
	w := newSyncWorld(t)
	seedSynced(t, w.db, w.groupA, bobUserID, "admin", activeExpiry)
	seedSynced(t, w.db, w.groupA, carolUserID, "reader", activeExpiry)
	now := laterTime
	svc, err := groups.NewService(w.store, groups.DenyAllCreation{}, groups.Options{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if items, err := svc.ListGroups(ctx, bobIdentity); err != nil || len(items) != 1 || items[0].Role != groups.RoleAdmin {
		t.Fatalf("bob list = %+v, %v", items, err)
	}
	if renamed, err := svc.RenameGroup(ctx, bobIdentity, w.groupA, "Via sync"); err != nil || renamed.Name != "Via sync" {
		t.Fatalf("synced admin rename = %+v, %v", renamed, err)
	}
	if _, err := svc.RenameGroup(ctx, carolIdentity, w.groupA, "Denied"); !errors.Is(err, groups.ErrForbidden) {
		t.Fatalf("synced reader rename error = %v, want ErrForbidden", err)
	}
	if _, err := svc.ArchiveGroup(ctx, bobIdentity, w.groupA); !errors.Is(err, groups.ErrForbidden) {
		t.Fatalf("synced admin archive error = %v, want ErrForbidden", err)
	}
	if err := svc.EnsureActivityAllowed(ctx, carolIdentity, w.groupA); err != nil {
		t.Fatalf("synced reader activity gate: %v", err)
	}

	w.expireSynced(t, w.groupA, carolUserID)
	w.expireSynced(t, w.groupA, bobUserID)
	for _, who := range []groups.Identity{bobIdentity, carolIdentity} {
		if err := svc.EnsureActivityAllowed(ctx, who, w.groupA); !errors.Is(err, groups.ErrNotFound) {
			t.Fatalf("%s activity gate after expiry = %v, want ErrNotFound", who.Subject, err)
		}
		if items, err := svc.ListGroups(ctx, who); err != nil || len(items) != 0 {
			t.Fatalf("%s list after expiry = %+v, %v", who.Subject, items, err)
		}
	}
	if archived, err := svc.ArchiveGroup(ctx, aliceIdentity, w.groupA); err != nil || archived.ArchivedAt == nil {
		t.Fatalf("manual owner archive = %+v, %v", archived, err)
	}
}
