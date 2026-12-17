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

func TestStoreCreateGroupWithOwnerIsAtomic(t *testing.T) {
	db := openDB(t)
	seedAccount(t, db, aliceUserID, "alice")
	store, err := pgstore.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	groupID := mustTenantID(t, groupAID)
	want := groups.Group{
		ID:        groupID,
		Kind:      groups.KindGroup,
		Name:      "Platform",
		CreatedAt: baseTime,
		UpdatedAt: baseTime,
	}
	created, err := store.CreateGroupWithOwner(ctx, want, aliceIdentity, groups.RoleOwner)
	if err != nil {
		t.Fatalf("CreateGroupWithOwner: %v", err)
	}
	if created.ID != groupID || created.Kind != groups.KindGroup || created.Name != "Platform" ||
		!created.CreatedAt.Equal(baseTime) || !created.UpdatedAt.Equal(baseTime) || created.Archived() {
		t.Fatalf("created group = %+v", created)
	}

	var (
		kind, name           string
		createdAt, updatedAt time.Time
		archivedAt           sql.NullTime
		role                 string
	)
	if err := db.QueryRow(`
		SELECT kind, name, created_at, updated_at, archived_at
		FROM tenants WHERE id = $1::uuid`, groupID.String()).Scan(
		&kind, &name, &createdAt, &updatedAt, &archivedAt); err != nil {
		t.Fatal(err)
	}
	if kind != "group" || name != "Platform" || !createdAt.Equal(baseTime) ||
		!updatedAt.Equal(baseTime) || archivedAt.Valid {
		t.Fatalf("stored tenant = kind %q name %q created %v updated %v archived %v",
			kind, name, createdAt, updatedAt, archivedAt)
	}
	if err := db.QueryRow(`
		SELECT role FROM memberships
		WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		groupID.String(), aliceUserID).Scan(&role); err != nil {
		t.Fatal(err)
	}
	if role != "owner" {
		t.Fatalf("owner membership role = %q, want owner", role)
	}
	if got := countRows(t, db, "tenants"); got != 1 {
		t.Fatalf("tenants = %d, want 1", got)
	}
	if got := countRows(t, db, "memberships"); got != 1 {
		t.Fatalf("memberships = %d, want 1", got)
	}

	// Unprovisioned owner: refused before any write.
	unprovisioned := mustTenantID(t, groupBID)
	if _, err := store.CreateGroupWithOwner(ctx, groups.Group{
		ID: unprovisioned, Kind: groups.KindGroup, Name: "Orphan",
		CreatedAt: baseTime, UpdatedAt: baseTime,
	}, ghostIdentity, groups.RoleOwner); !errors.Is(err, groups.ErrForbidden) {
		t.Fatalf("unprovisioned owner error = %v, want ErrForbidden", err)
	}
	if got := countWhere(t, db, `SELECT count(*) FROM tenants WHERE id = $1::uuid`, unprovisioned.String()); got != 0 {
		t.Fatal("unprovisioned creation wrote a tenant")
	}
	if got := countRowWhereMembership(t, db, unprovisioned); got != 0 {
		t.Fatal("unprovisioned creation wrote a membership")
	}

	// Duplicate group id fails closed and leaves the original intact.
	if _, err := store.CreateGroupWithOwner(ctx, groups.Group{
		ID: groupID, Kind: groups.KindGroup, Name: "Duplicate",
		CreatedAt: baseTime, UpdatedAt: baseTime,
	}, aliceIdentity, groups.RoleOwner); err == nil {
		t.Fatal("duplicate group id succeeded")
	}
	if got := countRows(t, db, "tenants"); got != 1 {
		t.Fatalf("duplicate create changed tenants count to %d", got)
	}
	if got := countRows(t, db, "memberships"); got != 1 {
		t.Fatalf("duplicate create changed memberships count to %d", got)
	}

	// A non-owner role violates the deferred owner invariant at commit and
	// rolls back both rows.
	rolledBack := mustTenantID(t, groupCID)
	if _, err := store.CreateGroupWithOwner(ctx, groups.Group{
		ID: rolledBack, Kind: groups.KindGroup, Name: "No owner",
		CreatedAt: baseTime, UpdatedAt: baseTime,
	}, aliceIdentity, groups.RoleAdmin); err == nil {
		t.Fatal("group without an owner committed")
	}
	if got := countWhere(t, db, `SELECT count(*) FROM tenants WHERE id = $1::uuid`, rolledBack.String()); got != 0 {
		t.Fatal("failed owner invariant left a group behind")
	}
	if got := countRowWhereMembership(t, db, rolledBack); got != 0 {
		t.Fatal("failed owner invariant left a membership behind")
	}

	// An invalid role fails the membership insert and rolls back the tenant.
	if _, err := store.CreateGroupWithOwner(ctx, groups.Group{
		ID: rolledBack, Kind: groups.KindGroup, Name: "Bad role",
		CreatedAt: baseTime, UpdatedAt: baseTime,
	}, aliceIdentity, groups.Role("bogus")); err == nil {
		t.Fatal("invalid owner role accepted")
	}
	if got := countWhere(t, db, `SELECT count(*) FROM tenants WHERE id = $1::uuid`, rolledBack.String()); got != 0 {
		t.Fatal("failed membership insert left a group behind")
	}
	if got := countRows(t, db, "tenants"); got != 1 || countRows(t, db, "memberships") != 1 {
		t.Fatalf("failed creation changed rows: tenants=%d memberships=%d",
			countRows(t, db, "tenants"), countRows(t, db, "memberships"))
	}
}

func countRowWhereMembership(t *testing.T, db *sql.DB, tenantID tenant.ID) int {
	t.Helper()
	return countWhere(t, db, `SELECT count(*) FROM memberships WHERE tenant_id = $1::uuid`, tenantID.String())
}

func TestStoreEnforcesRenameAndArchivePermissionsAtStorageLayer(t *testing.T) {
	db := openDB(t)
	seedAccount(t, db, aliceUserID, "alice")
	seedAccount(t, db, bobUserID, "bob")
	seedAccount(t, db, carolUserID, "carol")
	seedAccount(t, db, daveUserID, "dave")
	seedAccount(t, db, eveUserID, "eve")

	groupA := mustTenantID(t, groupAID)
	groupB := mustTenantID(t, groupBID)
	personalA := mustTenantID(t, personalAID)
	seedGroup(t, db, groupA, "Platform", baseTime, baseTime, nil, map[string]string{
		aliceUserID: "owner",
		bobUserID:   "admin",
		carolUserID: "member",
		daveUserID:  "reader",
	})
	seedGroup(t, db, groupB, "Other", baseTime, baseTime, nil, map[string]string{eveUserID: "owner"})
	seedPersonal(t, db, personalA, aliceUserID)

	store, err := pgstore.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	for _, tc := range []struct {
		name   string
		group  tenant.ID
		actor  groups.Identity
		role   groups.Role
		notFnd bool
	}{
		{"owner", groupA, aliceIdentity, groups.RoleOwner, false},
		{"admin", groupA, bobIdentity, groups.RoleAdmin, false},
		{"member", groupA, carolIdentity, groups.RoleMember, false},
		{"reader", groupA, daveIdentity, groups.RoleReader, false},
		{"stranger", groupA, eveIdentity, "", true},
		{"unprovisioned", groupA, ghostIdentity, "", true},
		{"cross tenant", groupB, aliceIdentity, "", true},
		{"personal", personalA, aliceIdentity, "", true},
		{"unknown", mustTenantID(t, groupCID), aliceIdentity, "", true},
	} {
		t.Run("get/"+tc.name, func(t *testing.T) {
			got, role, err := store.GetGroupForMember(ctx, tc.group, tc.actor)
			if tc.notFnd {
				if !errors.Is(err, groups.ErrNotFound) {
					t.Fatalf("error = %v, want ErrNotFound", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("GetGroupForMember: %v", err)
			}
			if got.ID != tc.group || role != tc.role {
				t.Fatalf("got id=%s role=%s, want id=%s role=%s", got.ID, role, tc.group, tc.role)
			}
		})
	}

	unknown := mustTenantID(t, groupCID)
	for _, tc := range []struct {
		name  string
		actor groups.Identity
		group tenant.ID
		want  error
	}{
		{"member", carolIdentity, groupA, groups.ErrForbidden},
		{"reader", daveIdentity, groupA, groups.ErrForbidden},
		{"stranger", eveIdentity, groupA, groups.ErrNotFound},
		{"unprovisioned", ghostIdentity, groupA, groups.ErrNotFound},
		{"cross tenant", aliceIdentity, groupB, groups.ErrNotFound},
		{"personal", aliceIdentity, personalA, groups.ErrNotFound},
		{"unknown", aliceIdentity, unknown, groups.ErrNotFound},
	} {
		t.Run("rename denied/"+tc.name, func(t *testing.T) {
			if _, err := store.UpdateGroupName(ctx, tc.group, tc.actor, "Hacked", laterTime); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			assertGroupRow(t, db, groupA, "Platform", baseTime, false)
		})
	}

	updated, err := store.UpdateGroupName(ctx, groupA, bobIdentity, "Admin name", laterTime)
	if err != nil {
		t.Fatalf("admin rename: %v", err)
	}
	if updated.ID != groupA || updated.Name != "Admin name" ||
		!updated.CreatedAt.Equal(baseTime) || !updated.UpdatedAt.Equal(laterTime) || updated.Archived() {
		t.Fatalf("admin rename result = %+v", updated)
	}
	updated, err = store.UpdateGroupName(ctx, groupA, aliceIdentity, "Owner name", lastTime)
	if err != nil {
		t.Fatalf("owner rename: %v", err)
	}
	if updated.Name != "Owner name" || !updated.UpdatedAt.Equal(lastTime) {
		t.Fatalf("owner rename result = %+v", updated)
	}

	for _, tc := range []struct {
		name  string
		actor groups.Identity
		group tenant.ID
		want  error
	}{
		{"admin", bobIdentity, groupA, groups.ErrForbidden},
		{"member", carolIdentity, groupA, groups.ErrForbidden},
		{"reader", daveIdentity, groupA, groups.ErrForbidden},
		{"stranger", eveIdentity, groupA, groups.ErrNotFound},
		{"unprovisioned", ghostIdentity, groupA, groups.ErrNotFound},
		{"cross tenant", aliceIdentity, groupB, groups.ErrNotFound},
		{"personal", aliceIdentity, personalA, groups.ErrNotFound},
		{"unknown", aliceIdentity, unknown, groups.ErrNotFound},
	} {
		t.Run("archive denied/"+tc.name, func(t *testing.T) {
			if _, err := store.ArchiveGroup(ctx, tc.group, tc.actor, laterTime); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			assertGroupRow(t, db, groupA, "Owner name", lastTime, false)
		})
	}

	archived, err := store.ArchiveGroup(ctx, groupA, aliceIdentity, laterTime)
	if err != nil {
		t.Fatalf("owner archive: %v", err)
	}
	if archived.ArchivedAt == nil || !archived.ArchivedAt.Equal(laterTime) ||
		!archived.UpdatedAt.Equal(laterTime) || archived.Name != "Owner name" {
		t.Fatalf("archived group = %+v", archived)
	}
	repeated, err := store.ArchiveGroup(ctx, groupA, aliceIdentity, lastTime)
	if err != nil {
		t.Fatalf("repeat owner archive: %v", err)
	}
	if repeated.ArchivedAt == nil || !repeated.ArchivedAt.Equal(laterTime) ||
		!repeated.UpdatedAt.Equal(laterTime) {
		t.Fatalf("repeat archive changed timestamps: %+v", repeated)
	}
	if _, err := store.ArchiveGroup(ctx, groupA, bobIdentity, lastTime); !errors.Is(err, groups.ErrForbidden) {
		t.Fatalf("admin archive of archived group error = %v, want ErrForbidden", err)
	}
	for _, actor := range []groups.Identity{aliceIdentity, bobIdentity} {
		if _, err := store.UpdateGroupName(ctx, groupA, actor, "After archive", lastTime); !errors.Is(err, groups.ErrArchived) {
			t.Fatalf("rename after archive error = %v, want ErrArchived", err)
		}
	}
	assertGroupRow(t, db, groupA, "Owner name", laterTime, true)

	for _, tc := range []struct {
		name  string
		actor groups.Identity
		want  int
	}{
		{"owner", aliceIdentity, 1},
		{"admin", bobIdentity, 1},
		{"member", carolIdentity, 1},
		{"reader", daveIdentity, 1},
		{"unprovisioned", ghostIdentity, 0},
	} {
		t.Run("list/"+tc.name, func(t *testing.T) {
			items, err := store.ListGroupsForMember(ctx, tc.actor)
			if err != nil {
				t.Fatalf("ListGroupsForMember: %v", err)
			}
			if tc.want == 0 {
				if items == nil || len(items) != 0 {
					t.Fatalf("list = %#v, want non-nil empty slice", items)
				}
				return
			}
			if len(items) != 1 || items[0].Group.ID != groupA || !items[0].Group.Archived() {
				t.Fatalf("list = %+v, want archived group A only", items)
			}
		})
	}
	eveItems, err := store.ListGroupsForMember(ctx, eveIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if len(eveItems) != 1 || eveItems[0].Group.ID != groupB || eveItems[0].Role != groups.RoleOwner {
		t.Fatalf("eve list = %+v, want only group B", eveItems)
	}
}

func assertGroupRow(t *testing.T, db *sql.DB, id tenant.ID, wantName string, wantUpdated time.Time, wantArchived bool) {
	t.Helper()
	var (
		name       string
		updatedAt  time.Time
		archivedAt sql.NullTime
	)
	if err := db.QueryRow(`
		SELECT name, updated_at, archived_at
		FROM tenants WHERE id = $1::uuid`, id.String()).Scan(&name, &updatedAt, &archivedAt); err != nil {
		t.Fatal(err)
	}
	if name != wantName || !updatedAt.Equal(wantUpdated) || archivedAt.Valid != wantArchived {
		t.Fatalf("group %s row = name %q updated %v archived %v, want name %q updated %v archived %v",
			id, name, updatedAt, archivedAt, wantName, wantUpdated, wantArchived)
	}
}

func TestGroupServiceLifecycleOverRealPostgres(t *testing.T) {
	db := openDB(t)
	seedAccount(t, db, aliceUserID, "alice")
	seedAccount(t, db, bobUserID, "bob")
	seedAccount(t, db, carolUserID, "carol")
	seedAccount(t, db, daveUserID, "dave")
	seedAccount(t, db, eveUserID, "eve")

	groupA := mustTenantID(t, groupAID)
	personalA := mustTenantID(t, personalAID)
	seedPersonal(t, db, personalA, aliceUserID)

	store, err := pgstore.New(db)
	if err != nil {
		t.Fatal(err)
	}
	now := baseTime
	svc, err := groups.NewService(store, groups.NewCreationAllowlist(aliceIdentity), groups.Options{
		Now: func() time.Time { return now },
		NewID: func() (tenant.ID, error) {
			return groupA, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if _, err := svc.CreateGroup(ctx, bobIdentity, "Unauthorized"); !errors.Is(err, groups.ErrForbidden) {
		t.Fatalf("unauthorized create error = %v, want ErrForbidden", err)
	}
	if got := countWhere(t, db, `SELECT count(*) FROM tenants WHERE kind = 'group'`); got != 0 {
		t.Fatalf("unauthorized create wrote %d group tenant(s)", got)
	}

	created, err := svc.CreateGroup(ctx, aliceIdentity, "  Platform  ")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if created.ID != groupA || created.Name != "Platform" || created.Kind != groups.KindGroup {
		t.Fatalf("created = %+v", created)
	}
	addMembership(t, db, groupA, bobUserID, "admin")
	addMembership(t, db, groupA, carolUserID, "member")
	addMembership(t, db, groupA, daveUserID, "reader")

	items, err := svc.ListGroups(ctx, aliceIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Group.ID != groupA || items[0].Role != groups.RoleOwner {
		t.Fatalf("alice list = %+v, want only owned group", items)
	}
	if items[0].Group.ID == personalA {
		t.Fatal("personal tenant listed as group")
	}

	if renamed, err := svc.RenameGroup(ctx, bobIdentity, groupA, "Admin rename"); err != nil || renamed.Name != "Admin rename" {
		t.Fatalf("admin rename = %+v, %v", renamed, err)
	}
	if _, err := svc.ArchiveGroup(ctx, bobIdentity, groupA); !errors.Is(err, groups.ErrForbidden) {
		t.Fatalf("admin archive error = %v, want ErrForbidden", err)
	}
	if err := svc.EnsureActivityAllowed(ctx, carolIdentity, groupA); err != nil {
		t.Fatalf("activity after denied archive refused: %v", err)
	}
	for _, actor := range []groups.Identity{carolIdentity, daveIdentity} {
		if _, err := svc.RenameGroup(ctx, actor, groupA, "Denied"); !errors.Is(err, groups.ErrForbidden) {
			t.Fatalf("member/reader rename error = %v, want ErrForbidden", err)
		}
		if _, err := svc.ArchiveGroup(ctx, actor, groupA); !errors.Is(err, groups.ErrForbidden) {
			t.Fatalf("member/reader archive error = %v, want ErrForbidden", err)
		}
	}
	for _, actor := range []groups.Identity{eveIdentity, ghostIdentity} {
		if _, err := svc.RenameGroup(ctx, actor, groupA, "Denied"); !errors.Is(err, groups.ErrNotFound) {
			t.Fatalf("non-member rename error = %v, want ErrNotFound", err)
		}
		if _, err := svc.ArchiveGroup(ctx, actor, groupA); !errors.Is(err, groups.ErrNotFound) {
			t.Fatalf("non-member archive error = %v, want ErrNotFound", err)
		}
		if err := svc.EnsureActivityAllowed(ctx, actor, groupA); !errors.Is(err, groups.ErrNotFound) {
			t.Fatalf("non-member activity error = %v, want ErrNotFound", err)
		}
	}
	if _, err := svc.RenameGroup(ctx, aliceIdentity, personalA, "Personal"); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("personal rename error = %v, want ErrNotFound", err)
	}
	if _, err := svc.ArchiveGroup(ctx, aliceIdentity, personalA); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("personal archive error = %v, want ErrNotFound", err)
	}
	if err := svc.EnsureActivityAllowed(ctx, aliceIdentity, personalA); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("personal activity error = %v, want ErrNotFound", err)
	}

	if renamed, err := svc.RenameGroup(ctx, aliceIdentity, groupA, "Owner rename"); err != nil || renamed.Name != "Owner rename" {
		t.Fatalf("owner rename = %+v, %v", renamed, err)
	}
	now = laterTime
	archived, err := svc.ArchiveGroup(ctx, aliceIdentity, groupA)
	if err != nil {
		t.Fatalf("owner archive: %v", err)
	}
	if archived.ArchivedAt == nil || !archived.ArchivedAt.Equal(laterTime) {
		t.Fatalf("archived = %+v", archived)
	}
	if _, err := svc.RenameGroup(ctx, bobIdentity, groupA, "After archive"); !errors.Is(err, groups.ErrArchived) {
		t.Fatalf("rename after archive error = %v, want ErrArchived", err)
	}
	if err := svc.EnsureActivityAllowed(ctx, carolIdentity, groupA); !errors.Is(err, groups.ErrArchived) {
		t.Fatalf("archived activity error = %v, want ErrArchived", err)
	}
	now = lastTime
	repeated, err := svc.ArchiveGroup(ctx, aliceIdentity, groupA)
	if err != nil || repeated.ArchivedAt == nil || !repeated.ArchivedAt.Equal(laterTime) {
		t.Fatalf("repeat archive = %+v, %v", repeated, err)
	}
	items, err = svc.ListGroups(ctx, aliceIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || !items[0].Group.Archived() || items[0].Role != groups.RoleOwner {
		t.Fatalf("alice list after archive = %+v", items)
	}
}

func waitForLockWaiters(t *testing.T, db *sql.DB, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		var waiting int
		if err := db.QueryRow(`
			SELECT count(*)
			FROM pg_stat_activity
			WHERE datname = current_database()
			  AND wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected %d lock waiter(s), saw %d", want, waiting)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestStoreRenameWaitsForMembershipRoleLock(t *testing.T) {
	t.Run("gateway lock order", func(t *testing.T) { renameDuringDemotion(t, true, false) })
	t.Run("membership first", func(t *testing.T) { renameDuringDemotion(t, false, false) })
	t.Run("effective memberships gateway lock order", func(t *testing.T) { renameDuringDemotion(t, true, true) })
	t.Run("effective memberships membership first", func(t *testing.T) { renameDuringDemotion(t, false, true) })
}

func renameDuringDemotion(t *testing.T, tenantFirst, effective bool) {
	db := openDB(t)
	var opts []pgstore.Option
	if effective {
		applyMigration(t, db, migration0011Up)
		opts = append(opts, pgstore.WithEffectiveMemberships())
	}
	seedAccount(t, db, aliceUserID, "alice")
	seedAccount(t, db, bobUserID, "bob")
	groupA := mustTenantID(t, groupAID)
	seedGroup(t, db, groupA, "Platform", baseTime, baseTime, nil, map[string]string{
		aliceUserID: "owner",
		bobUserID:   "admin",
	})
	store, err := pgstore.New(db, opts...)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	blocker, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback() }()

	if tenantFirst {
		if _, err := blocker.ExecContext(ctx, `SELECT 1 FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, groupA.String()); err != nil {
			t.Fatal(err)
		}
	} else {
		// Make the rename the first backend to detect the deliberately
		// inverted lock order, so its transaction must retry.
		if _, err := blocker.ExecContext(ctx, `SET LOCAL deadlock_timeout = '10s'`); err != nil {
			t.Fatal(err)
		}
	}

	var dummy int
	if err := blocker.QueryRowContext(ctx, `
		SELECT 1 FROM memberships
		WHERE tenant_id = $1::uuid AND user_id = $2::uuid
		FOR UPDATE`, groupA.String(), bobUserID).Scan(&dummy); err != nil {
		t.Fatal(err)
	}

	result := make(chan error, 1)
	go func() {
		callCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := store.UpdateGroupName(callCtx, groupA, bobIdentity, "Hacked", laterTime)
		result <- err
	}()
	waitForLockWaiters(t, db, 1, 20*time.Second)

	if _, err := blocker.ExecContext(ctx, `
		UPDATE memberships SET role = 'member'
		WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		groupA.String(), bobUserID); err != nil {
		t.Fatal(err)
	}
	if err := blocker.Commit(); err != nil {
		t.Fatal(err)
	}

	if err := <-result; !errors.Is(err, groups.ErrForbidden) {
		t.Fatalf("rename after role demotion error = %v, want ErrForbidden", err)
	}
	assertGroupRow(t, db, groupA, "Platform", baseTime, false)
}

func TestArchiveHoldsLockAndSerializesWithRename(t *testing.T) {
	db := openDB(t)
	seedAccount(t, db, aliceUserID, "alice")
	groupA := mustTenantID(t, groupAID)
	seedGroup(t, db, groupA, "Platform", baseTime, baseTime, nil, map[string]string{
		aliceUserID: "owner",
	})
	store, err := pgstore.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	blocker, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback() }()
	var dummy int
	if err := blocker.QueryRowContext(ctx, `
		SELECT 1 FROM memberships
		WHERE tenant_id = $1::uuid AND user_id = $2::uuid
		FOR UPDATE`, groupA.String(), aliceUserID).Scan(&dummy); err != nil {
		t.Fatal(err)
	}

	type archiveOutcome struct {
		group groups.Group
		err   error
	}
	archivedCh := make(chan archiveOutcome, 1)
	go func() {
		callCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		g, err := store.ArchiveGroup(callCtx, groupA, aliceIdentity, laterTime)
		archivedCh <- archiveOutcome{group: g, err: err}
	}()
	// Archive holds the tenant row lock while waiting on the membership lock.
	waitForLockWaiters(t, db, 1, 20*time.Second)

	renameCh := make(chan error, 1)
	go func() {
		callCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := store.UpdateGroupName(callCtx, groupA, aliceIdentity, "Race", lastTime)
		renameCh <- err
	}()
	// Rename now waits on the tenant row lock held by the archive transaction.
	waitForLockWaiters(t, db, 2, 20*time.Second)

	if err := blocker.Commit(); err != nil {
		t.Fatal(err)
	}

	out := <-archivedCh
	if out.err != nil {
		t.Fatalf("archive: %v", out.err)
	}
	if out.group.ArchivedAt == nil || !out.group.ArchivedAt.Equal(laterTime) {
		t.Fatalf("archive result = %+v", out.group)
	}
	if err := <-renameCh; !errors.Is(err, groups.ErrArchived) {
		t.Fatalf("rename serialized after archive error = %v, want ErrArchived", err)
	}
	assertGroupRow(t, db, groupA, "Platform", laterTime, true)
}
