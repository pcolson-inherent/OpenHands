package groups_test

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/groups"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

const (
	groupID    = "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	groupID2   = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	groupID3   = "7c1d2e3f-4a5b-4c6d-8e7f-8091a2b3c4d5"
	personalID = "11111111-2222-4333-8444-555555555555"
)

var (
	alice = groups.Identity{Issuer: "https://idp.example/realms/canvas", Subject: "alice"}
	bob   = groups.Identity{Issuer: "https://idp.example/realms/canvas", Subject: "bob"}
	carol = groups.Identity{Issuer: "https://idp.example/realms/canvas", Subject: "carol"}
)

var (
	now1 = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	now2 = now1.Add(time.Hour)
)

func mustID(t *testing.T, raw string) tenant.ID {
	t.Helper()
	id, err := tenant.Parse(raw)
	if err != nil {
		t.Fatalf("tenant.Parse(%q): %v", raw, err)
	}
	return id
}

func allowedCreator(identities ...groups.Identity) groups.CreationAuthorizer {
	allow := map[groups.Identity]struct{}{}
	for _, id := range identities {
		allow[id] = struct{}{}
	}
	return groups.CreationAuthorizerFunc(func(_ context.Context, actor groups.Identity) error {
		if _, ok := allow[actor]; ok {
			return nil
		}
		return groups.ErrForbidden
	})
}

func newService(t *testing.T, store groups.Storage, creator groups.CreationAuthorizer, ids ...string) *groups.Service {
	t.Helper()
	if len(ids) == 0 {
		ids = []string{groupID}
	}
	var mu sync.Mutex
	next := 0
	svc, err := groups.NewService(store, creator, groups.Options{
		Now: func() time.Time { return now1 },
		NewID: func() (tenant.ID, error) {
			mu.Lock()
			defer mu.Unlock()
			if next >= len(ids) {
				return tenant.ID{}, errors.New("test id generator exhausted")
			}
			id := mustID(t, ids[next])
			next++
			return id, nil
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

// fakeStorage is an in-memory implementation of the storage branching
// contract. It records calls so tests can prove denied or archived operations
// never reach the write path, and it seeds personal tenants to prove the
// service refuses to modify or list them.
type fakeStorage struct {
	mu sync.Mutex

	groups map[string]groups.Group
	roles  map[string]map[groups.Identity]groups.Role

	createCalls  int
	getCalls     int
	updateCalls  int
	archiveCalls int
	listCalls    int

	createErr  error
	getErr     error
	updateErr  error
	archiveErr error
	listErr    error

	lastCreate      groups.Group
	lastOwner       groups.Identity
	lastOwnerRole   groups.Role
	lastUpdateName  string
	lastArchiveTime time.Time
	lastListMember  groups.Identity
}

func newFakeStorage() *fakeStorage {
	return &fakeStorage{
		groups: map[string]groups.Group{},
		roles:  map[string]map[groups.Identity]groups.Role{},
	}
}

func cloneGroup(g groups.Group) groups.Group {
	out := g
	if g.ArchivedAt != nil {
		at := *g.ArchivedAt
		out.ArchivedAt = &at
	}
	return out
}

func (s *fakeStorage) seed(g groups.Group, members map[groups.Identity]groups.Role) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := g.ID.String()
	s.groups[key] = cloneGroup(g)
	if members != nil {
		s.roles[key] = map[groups.Identity]groups.Role{}
		for id, role := range members {
			s.roles[key][id] = role
		}
	}
}

func (s *fakeStorage) snapshot(id string) (groups.Group, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[id]
	return cloneGroup(g), ok
}

func (s *fakeStorage) createCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createCalls
}

func (s *fakeStorage) updateCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updateCalls
}

func (s *fakeStorage) archiveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.archiveCalls
}

func (s *fakeStorage) CreateGroupWithOwner(ctx context.Context, group groups.Group, owner groups.Identity, ownerRole groups.Role) (groups.Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.createCalls++
	s.lastCreate = cloneGroup(group)
	s.lastOwner = owner
	s.lastOwnerRole = ownerRole
	if s.createErr != nil {
		return groups.Group{}, s.createErr
	}
	if group.Kind != groups.KindGroup {
		return groups.Group{}, groups.ErrInvalidTenant
	}
	key := group.ID.String()
	if _, exists := s.groups[key]; exists {
		return groups.Group{}, groups.ErrUnavailable
	}
	s.groups[key] = cloneGroup(group)
	if s.roles[key] == nil {
		s.roles[key] = map[groups.Identity]groups.Role{}
	}
	s.roles[key][owner] = ownerRole
	return cloneGroup(group), nil
}

func (s *fakeStorage) GetGroupForMember(ctx context.Context, groupID tenant.ID, member groups.Identity) (groups.Group, groups.Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls++
	if s.getErr != nil {
		return groups.Group{}, "", s.getErr
	}
	g, ok := s.groups[groupID.String()]
	if !ok {
		return groups.Group{}, "", groups.ErrNotFound
	}
	role, ok := s.roles[groupID.String()][member]
	if !ok {
		return groups.Group{}, "", groups.ErrNotFound
	}
	return cloneGroup(g), role, nil
}

func (s *fakeStorage) UpdateGroupName(ctx context.Context, groupID tenant.ID, actor groups.Identity, name string, updatedAt time.Time) (groups.Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updateCalls++
	s.lastUpdateName = name
	if s.updateErr != nil {
		return groups.Group{}, s.updateErr
	}
	key := groupID.String()
	g, ok := s.groups[key]
	if !ok || g.Kind != groups.KindGroup {
		return groups.Group{}, groups.ErrNotFound
	}
	role, ok := s.roles[key][actor]
	if !ok {
		return groups.Group{}, groups.ErrNotFound
	}
	if !role.CanRenameGroup() {
		return groups.Group{}, groups.ErrForbidden
	}
	if g.ArchivedAt != nil {
		return groups.Group{}, groups.ErrArchived
	}
	g.Name = name
	g.UpdatedAt = updatedAt.UTC()
	s.groups[key] = g
	return cloneGroup(g), nil
}

func (s *fakeStorage) ArchiveGroup(ctx context.Context, groupID tenant.ID, actor groups.Identity, archivedAt time.Time) (groups.Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.archiveCalls++
	s.lastArchiveTime = archivedAt
	if s.archiveErr != nil {
		return groups.Group{}, s.archiveErr
	}
	key := groupID.String()
	g, ok := s.groups[key]
	if !ok || g.Kind != groups.KindGroup {
		return groups.Group{}, groups.ErrNotFound
	}
	role, ok := s.roles[key][actor]
	if !ok {
		return groups.Group{}, groups.ErrNotFound
	}
	if !role.CanArchiveGroup() {
		return groups.Group{}, groups.ErrForbidden
	}
	if g.ArchivedAt == nil {
		at := archivedAt.UTC()
		g.ArchivedAt = &at
		g.UpdatedAt = at
		s.groups[key] = g
	}
	return cloneGroup(g), nil
}

func (s *fakeStorage) ListGroupsForMember(ctx context.Context, member groups.Identity) ([]groups.GroupMembership, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listCalls++
	s.lastListMember = member
	if s.listErr != nil {
		return nil, s.listErr
	}
	out := make([]groups.GroupMembership, 0)
	for key, g := range s.groups {
		if role, ok := s.roles[key][member]; ok {
			out = append(out, groups.GroupMembership{Group: cloneGroup(g), Role: role})
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Construction and explicit creation authorization
// ---------------------------------------------------------------------------

func TestNewServiceRequiresStorageAndExplicitCreationAuthorizer(t *testing.T) {
	store := newFakeStorage()
	creator := allowedCreator(alice)

	if _, err := groups.NewService(nil, creator, groups.Options{}); err == nil {
		t.Fatal("NewService accepted a nil storage")
	}
	if _, err := groups.NewService(store, nil, groups.Options{}); err == nil {
		t.Fatal("NewService accepted a nil creation authorizer; creation must be explicitly authorized")
	}
	if _, err := groups.NewService(store, groups.DenyAllCreation{}, groups.Options{}); err != nil {
		t.Fatalf("NewService with DenyAllCreation: %v", err)
	}
}

func TestCreateGroupRequiresExplicitAuthorizationAndCreatesOwnerAtomically(t *testing.T) {
	store := newFakeStorage()
	svc := newService(t, store, allowedCreator(alice))

	if _, err := svc.CreateGroup(context.Background(), bob, "Platform"); !errors.Is(err, groups.ErrForbidden) {
		t.Fatalf("unauthorized CreateGroup error = %v, want ErrForbidden", err)
	}
	if store.createCount() != 0 {
		t.Fatalf("storage create called %d times for an unauthorized caller", store.createCount())
	}

	created, err := svc.CreateGroup(context.Background(), alice, "  Platform  ")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if created.ID.String() != groupID || created.Kind != groups.KindGroup || created.Name != "Platform" {
		t.Fatalf("created group = %+v", created)
	}
	if !created.CreatedAt.Equal(now1) || !created.UpdatedAt.Equal(now1) || created.ArchivedAt != nil {
		t.Fatalf("created timestamps = %+v", created)
	}
	if store.createCount() != 1 {
		t.Fatalf("storage create calls = %d, want 1", store.createCount())
	}
	if store.lastOwner != alice || store.lastOwnerRole != groups.RoleOwner {
		t.Fatalf("atomic owner = %+v %q, want alice owner", store.lastOwner, store.lastOwnerRole)
	}
	if store.lastCreate.ID.String() != groupID || store.lastCreate.Name != "Platform" {
		t.Fatalf("storage received %+v", store.lastCreate)
	}
	stored, ok := store.snapshot(groupID)
	if !ok || stored.Name != "Platform" {
		t.Fatalf("stored group = %+v, ok=%v", stored, ok)
	}
}

func TestCreateGroupDeniesByDefaultAndFailsClosedWhenAuthorizationIsUnavailable(t *testing.T) {
	t.Run("deny-all policy never reaches storage", func(t *testing.T) {
		store := newFakeStorage()
		svc := newService(t, store, groups.DenyAllCreation{})
		if _, err := svc.CreateGroup(context.Background(), alice, "Platform"); !errors.Is(err, groups.ErrForbidden) {
			t.Fatalf("error = %v, want ErrForbidden", err)
		}
		if store.createCount() != 0 {
			t.Fatalf("storage create calls = %d, want 0", store.createCount())
		}
	})

	t.Run("policy outage is unavailable and creates nothing", func(t *testing.T) {
		store := newFakeStorage()
		creator := groups.CreationAuthorizerFunc(func(context.Context, groups.Identity) error {
			return groups.ErrUnavailable
		})
		svc := newService(t, store, creator)
		if _, err := svc.CreateGroup(context.Background(), alice, "Platform"); !errors.Is(err, groups.ErrUnavailable) {
			t.Fatalf("error = %v, want ErrUnavailable", err)
		}
		if store.createCount() != 0 {
			t.Fatalf("storage create calls = %d, want 0", store.createCount())
		}
	})

	t.Run("allowlist authorizer accepts only listed identities", func(t *testing.T) {
		store := newFakeStorage()
		allow := groups.NewCreationAllowlist(alice)
		svc := newService(t, store, allow)
		if _, err := svc.CreateGroup(context.Background(), bob, "Platform"); !errors.Is(err, groups.ErrForbidden) {
			t.Fatalf("bob error = %v, want ErrForbidden", err)
		}
		if _, err := svc.CreateGroup(context.Background(), alice, "Platform"); err != nil {
			t.Fatalf("alice CreateGroup: %v", err)
		}
	})
}

func TestCreateGroupValidatesIdentityAndName(t *testing.T) {
	store := newFakeStorage()
	minimal := groups.Identity{Issuer: "i", Subject: "x"}
	svc := newService(t, store, allowedCreator(alice, groups.Identity{Issuer: "", Subject: "x"}, groups.Identity{Issuer: "i", Subject: ""}, minimal), groupID, groupID2)

	if _, err := svc.CreateGroup(context.Background(), groups.Identity{Issuer: "i", Subject: "  "}, "Platform"); !errors.Is(err, groups.ErrUnauthenticated) {
		t.Fatalf("blank subject error = %v, want ErrUnauthenticated", err)
	}
	if store.createCount() != 0 {
		t.Fatalf("storage called for an unauthenticated identity")
	}

	invalidNames := map[string]string{
		"empty":             "",
		"blank":             "   \t ",
		"leading newline":   "\nPlatform",
		"control character": "Plat\x00form",
		"too many runes":    strings.Repeat("a", 101),
		"invalid utf-8":     string([]byte{0xff, 0xfe}),
	}
	for name, input := range invalidNames {
		t.Run(name, func(t *testing.T) {
			if _, err := svc.CreateGroup(context.Background(), alice, input); !errors.Is(err, groups.ErrInvalidName) {
				t.Fatalf("CreateGroup(%q) error = %v, want ErrInvalidName", input, err)
			}
		})
	}

	if _, err := svc.CreateGroup(context.Background(), alice, strings.Repeat("é", 100)); err != nil {
		t.Fatalf("100-rune name rejected: %v", err)
	}
	if _, err := svc.CreateGroup(context.Background(), minimal, "Platform"); err != nil {
		t.Fatalf("valid minimal identity rejected: %v", err)
	}
}

func TestCreateGroupFailsClosedOnGeneratorAndStorageFailures(t *testing.T) {
	t.Run("generator failure", func(t *testing.T) {
		store := newFakeStorage()
		svc, err := groups.NewService(store, allowedCreator(alice), groups.Options{
			Now:   func() time.Time { return now1 },
			NewID: func() (tenant.ID, error) { return tenant.ID{}, errors.New("entropy source leaked detail") },
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.CreateGroup(context.Background(), alice, "Platform")
		if !errors.Is(err, groups.ErrUnavailable) {
			t.Fatalf("error = %v, want ErrUnavailable", err)
		}
		if strings.Contains(err.Error(), "entropy") {
			t.Fatalf("error leaks generator detail: %v", err)
		}
		if store.createCount() != 0 {
			t.Fatalf("storage called after id generation failure")
		}
	})

	t.Run("storage failure leaves no group or owner", func(t *testing.T) {
		store := newFakeStorage()
		store.createErr = errors.New("transaction failed: secret-token")
		svc := newService(t, store, allowedCreator(alice))
		_, err := svc.CreateGroup(context.Background(), alice, "Platform")
		if !errors.Is(err, groups.ErrUnavailable) {
			t.Fatalf("error = %v, want ErrUnavailable", err)
		}
		if strings.Contains(err.Error(), "secret-token") {
			t.Fatalf("error leaks storage detail: %v", err)
		}
		if _, ok := store.snapshot(groupID); ok {
			t.Fatal("failed atomic create left a group behind")
		}
	})

	t.Run("generator returning an invalid uuid", func(t *testing.T) {
		store := newFakeStorage()
		svc, err := groups.NewService(store, allowedCreator(alice), groups.Options{
			NewID: func() (tenant.ID, error) { return tenant.ID{}, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.CreateGroup(context.Background(), alice, "Platform"); !errors.Is(err, groups.ErrUnavailable) {
			t.Fatalf("error = %v, want ErrUnavailable", err)
		}
		if store.createCount() != 0 {
			t.Fatalf("storage called with invalid generated id")
		}
	})
}

// ---------------------------------------------------------------------------
// Rename
// ---------------------------------------------------------------------------

func TestRenameGroupPreservesIdentifier(t *testing.T) {
	store := newFakeStorage()
	store.seed(groups.Group{
		ID: mustID(t, groupID), Kind: groups.KindGroup, Name: "Platform",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{alice: groups.RoleOwner})
	// Advance the clock for the rename.
	svc, err := groups.NewService(store, allowedCreator(alice), groups.Options{
		Now:   func() time.Time { return now2 },
		NewID: func() (tenant.ID, error) { return mustID(t, groupID2), nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	renamed, err := svc.RenameGroup(context.Background(), alice, mustID(t, groupID), "  Platform Core  ")
	if err != nil {
		t.Fatalf("RenameGroup: %v", err)
	}
	if renamed.ID.String() != groupID {
		t.Fatalf("rename changed id: %q", renamed.ID.String())
	}
	if renamed.Name != "Platform Core" {
		t.Fatalf("name = %q", renamed.Name)
	}
	if !renamed.UpdatedAt.Equal(now2) || !renamed.CreatedAt.Equal(now1) {
		t.Fatalf("timestamps changed unexpectedly: %+v", renamed)
	}
	stored, _ := store.snapshot(groupID)
	if stored.ID.String() != groupID || stored.Name != "Platform Core" {
		t.Fatalf("stored group = %+v", stored)
	}
	if store.updateCount() != 1 {
		t.Fatalf("update calls = %d, want 1", store.updateCount())
	}
}

func TestRenameGroupRefusesUnauthorizedArchivedPersonalAndCrossTenantAccess(t *testing.T) {
	newSeeded := func() (*fakeStorage, *groups.Service) {
		store := newFakeStorage()
		store.seed(groups.Group{
			ID: mustID(t, groupID), Kind: groups.KindGroup, Name: "Platform",
			CreatedAt: now1, UpdatedAt: now1,
		}, map[groups.Identity]groups.Role{
			alice: groups.RoleOwner,
			carol: groups.RoleAdmin,
			bob:   groups.RoleMember,
		})
		store.seed(groups.Group{
			ID: mustID(t, groupID2), Kind: groups.KindGroup, Name: "Archived",
			CreatedAt: now1, UpdatedAt: now1, ArchivedAt: &now1,
		}, map[groups.Identity]groups.Role{alice: groups.RoleOwner})
		store.seed(groups.Group{
			ID: mustID(t, personalID), Kind: groups.KindPersonal, Name: "Alice personal",
			CreatedAt: now1, UpdatedAt: now1,
		}, map[groups.Identity]groups.Role{alice: groups.RoleOwner})
		return store, newService(t, store, allowedCreator(alice))
	}

	t.Run("admin can rename without changing id", func(t *testing.T) {
		store, svc := newSeeded()
		renamed, err := svc.RenameGroup(context.Background(), carol, mustID(t, groupID), "Admin Rename")
		if err != nil {
			t.Fatalf("admin RenameGroup: %v", err)
		}
		if renamed.ID.String() != groupID || renamed.Name != "Admin Rename" {
			t.Fatalf("admin rename result = %+v", renamed)
		}
		if store.updateCount() != 1 {
			t.Fatalf("update calls = %d, want 1", store.updateCount())
		}
	})

	t.Run("member cannot rename", func(t *testing.T) {
		store, svc := newSeeded()
		if _, err := svc.RenameGroup(context.Background(), bob, mustID(t, groupID), "Hacked"); !errors.Is(err, groups.ErrForbidden) {
			t.Fatalf("error = %v, want ErrForbidden", err)
		}
		if store.updateCount() != 0 {
			t.Fatalf("storage update called for a non-manager")
		}
		stored, _ := store.snapshot(groupID)
		if stored.Name != "Platform" {
			t.Fatalf("group name mutated: %q", stored.Name)
		}
	})

	t.Run("stranger cannot rename", func(t *testing.T) {
		store, svc := newSeeded()
		intruder := groups.Identity{Issuer: "https://idp.example/realms/canvas", Subject: "mallory"}
		if _, err := svc.RenameGroup(context.Background(), intruder, mustID(t, groupID), "Hacked"); !errors.Is(err, groups.ErrNotFound) {
			t.Fatalf("error = %v, want ErrNotFound", err)
		}
		if store.updateCount() != 0 {
			t.Fatalf("storage update called for a stranger")
		}
	})

	t.Run("archived group cannot be renamed", func(t *testing.T) {
		store, svc := newSeeded()
		if _, err := svc.RenameGroup(context.Background(), alice, mustID(t, groupID2), "Renamed"); !errors.Is(err, groups.ErrArchived) {
			t.Fatalf("error = %v, want ErrArchived", err)
		}
		if store.updateCount() != 0 {
			t.Fatalf("storage update called on archived group")
		}
		stored, _ := store.snapshot(groupID2)
		if stored.Name != "Archived" {
			t.Fatalf("archived group mutated: %q", stored.Name)
		}
	})

	t.Run("personal tenant cannot be modified", func(t *testing.T) {
		store, svc := newSeeded()
		if _, err := svc.RenameGroup(context.Background(), alice, mustID(t, personalID), "Renamed"); !errors.Is(err, groups.ErrNotFound) {
			t.Fatalf("error = %v, want ErrNotFound", err)
		}
		if store.updateCount() != 0 {
			t.Fatalf("storage update called on personal tenant")
		}
		stored, _ := store.snapshot(personalID)
		if stored.Name != "Alice personal" {
			t.Fatalf("personal tenant mutated: %q", stored.Name)
		}
	})

	t.Run("invalid name and invalid id fail before lookup", func(t *testing.T) {
		store, svc := newSeeded()
		if _, err := svc.RenameGroup(context.Background(), alice, mustID(t, groupID), "\n"); !errors.Is(err, groups.ErrInvalidName) {
			t.Fatalf("invalid name error = %v, want ErrInvalidName", err)
		}
		if _, err := svc.RenameGroup(context.Background(), alice, tenant.ID{}, "Renamed"); !errors.Is(err, groups.ErrInvalidTenant) {
			t.Fatalf("invalid id error = %v, want ErrInvalidTenant", err)
		}
		if store.getCalls != 0 {
			t.Fatalf("storage lookups = %d, want 0", store.getCalls)
		}
	})
}

// ---------------------------------------------------------------------------
// Archive and activity guard
// ---------------------------------------------------------------------------

func TestArchiveGroupIsIdempotentAndRefusesNonManagersOrOtherTenants(t *testing.T) {
	seed := func() *fakeStorage {
		store := newFakeStorage()
		store.seed(groups.Group{
			ID: mustID(t, groupID), Kind: groups.KindGroup, Name: "Platform",
			CreatedAt: now1, UpdatedAt: now1,
		}, map[groups.Identity]groups.Role{
			alice: groups.RoleOwner,
			carol: groups.RoleAdmin,
			bob:   groups.RoleMember,
		})
		store.seed(groups.Group{
			ID: mustID(t, personalID), Kind: groups.KindPersonal, Name: "Alice personal",
			CreatedAt: now1, UpdatedAt: now1,
		}, map[groups.Identity]groups.Role{alice: groups.RoleOwner})
		return store
	}

	t.Run("owner archives and repeat archive is idempotent", func(t *testing.T) {
		store := seed()
		svc, err := groups.NewService(store, allowedCreator(alice), groups.Options{
			Now:   func() time.Time { return now2 },
			NewID: func() (tenant.ID, error) { return mustID(t, groupID2), nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		archived, err := svc.ArchiveGroup(context.Background(), alice, mustID(t, groupID))
		if err != nil {
			t.Fatalf("ArchiveGroup: %v", err)
		}
		if archived.ArchivedAt == nil || !archived.ArchivedAt.Equal(now2) {
			t.Fatalf("archived_at = %v, want %v", archived.ArchivedAt, now2)
		}
		if store.archiveCount() != 1 {
			t.Fatalf("archive calls = %d, want 1", store.archiveCount())
		}

		again, err := svc.ArchiveGroup(context.Background(), alice, mustID(t, groupID))
		if err != nil {
			t.Fatalf("second ArchiveGroup: %v", err)
		}
		if again.ArchivedAt == nil || !again.ArchivedAt.Equal(now2) {
			t.Fatalf("second archive changed archived_at: %v", again.ArchivedAt)
		}
		if store.archiveCount() != 1 {
			t.Fatalf("archive write repeated on already archived group: %d", store.archiveCount())
		}
	})

	t.Run("admin cannot archive even though admin can rename", func(t *testing.T) {
		store := seed()
		svc := newService(t, store, allowedCreator(alice))
		if _, err := svc.ArchiveGroup(context.Background(), carol, mustID(t, groupID)); !errors.Is(err, groups.ErrForbidden) {
			t.Fatalf("admin archive error = %v, want ErrForbidden", err)
		}
		if store.archiveCount() != 0 {
			t.Fatalf("archive write called for admin")
		}
		stored, _ := store.snapshot(groupID)
		if stored.ArchivedAt != nil {
			t.Fatal("group archived by admin")
		}
	})

	t.Run("member cannot archive", func(t *testing.T) {
		store := seed()
		svc := newService(t, store, allowedCreator(alice))
		if _, err := svc.ArchiveGroup(context.Background(), bob, mustID(t, groupID)); !errors.Is(err, groups.ErrForbidden) {
			t.Fatalf("error = %v, want ErrForbidden", err)
		}
		if store.archiveCount() != 0 {
			t.Fatalf("archive write called for member")
		}
		stored, _ := store.snapshot(groupID)
		if stored.ArchivedAt != nil {
			t.Fatal("group archived by unauthorized member")
		}
	})

	t.Run("stranger cannot archive", func(t *testing.T) {
		store := seed()
		svc := newService(t, store, allowedCreator(alice))
		intruder := groups.Identity{Issuer: "https://idp.example/realms/canvas", Subject: "mallory"}
		if _, err := svc.ArchiveGroup(context.Background(), intruder, mustID(t, groupID)); !errors.Is(err, groups.ErrNotFound) {
			t.Fatalf("error = %v, want ErrNotFound", err)
		}
		if store.archiveCount() != 0 {
			t.Fatalf("archive write called for stranger")
		}
	})

	t.Run("personal tenant cannot be archived", func(t *testing.T) {
		store := seed()
		svc := newService(t, store, allowedCreator(alice))
		if _, err := svc.ArchiveGroup(context.Background(), alice, mustID(t, personalID)); !errors.Is(err, groups.ErrNotFound) {
			t.Fatalf("error = %v, want ErrNotFound", err)
		}
		if store.archiveCount() != 0 {
			t.Fatalf("archive write called on personal tenant")
		}
		stored, _ := store.snapshot(personalID)
		if stored.ArchivedAt != nil {
			t.Fatal("personal tenant archived")
		}
	})

	t.Run("archived activity is refused", func(t *testing.T) {
		store := seed()
		svc := newService(t, store, allowedCreator(alice))
		if err := svc.EnsureActivityAllowed(context.Background(), alice, mustID(t, groupID)); err != nil {
			t.Fatalf("activity before archive refused: %v", err)
		}
		if _, err := svc.ArchiveGroup(context.Background(), alice, mustID(t, groupID)); err != nil {
			t.Fatalf("ArchiveGroup: %v", err)
		}
		if err := svc.EnsureActivityAllowed(context.Background(), alice, mustID(t, groupID)); !errors.Is(err, groups.ErrArchived) {
			t.Fatalf("activity after archive error = %v, want ErrArchived", err)
		}
		if err := svc.EnsureActivityAllowed(context.Background(), bob, mustID(t, groupID)); !errors.Is(err, groups.ErrArchived) {
			t.Fatalf("member activity after archive error = %v, want ErrArchived", err)
		}
	})
}

func TestActivityGuardRefusesCrossTenantPersonalAndUnknownGroups(t *testing.T) {
	store := newFakeStorage()
	store.seed(groups.Group{
		ID: mustID(t, groupID), Kind: groups.KindGroup, Name: "Platform",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{alice: groups.RoleOwner, bob: groups.RoleReader})
	store.seed(groups.Group{
		ID: mustID(t, personalID), Kind: groups.KindPersonal, Name: "Alice personal",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{alice: groups.RoleOwner})
	svc := newService(t, store, allowedCreator(alice))

	if err := svc.EnsureActivityAllowed(context.Background(), bob, mustID(t, groupID)); err != nil {
		t.Fatalf("read member refused activity: %v", err)
	}
	if err := svc.EnsureActivityAllowed(context.Background(), alice, mustID(t, personalID)); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("personal tenant activity error = %v, want ErrNotFound", err)
	}
	if err := svc.EnsureActivityAllowed(context.Background(), alice, mustID(t, groupID3)); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("unknown group activity error = %v, want ErrNotFound", err)
	}
	if err := svc.EnsureActivityAllowed(context.Background(), groups.Identity{}, mustID(t, groupID)); !errors.Is(err, groups.ErrUnauthenticated) {
		t.Fatalf("unauthenticated activity error = %v, want ErrUnauthenticated", err)
	}
}

// ---------------------------------------------------------------------------
// Listing and error normalization
// ---------------------------------------------------------------------------

func TestListGroupsFiltersPersonalTenantsAndSortsDeterministically(t *testing.T) {
	store := newFakeStorage()
	store.seed(groups.Group{
		ID: mustID(t, groupID2), Kind: groups.KindGroup, Name: "Later",
		CreatedAt: now2, UpdatedAt: now2,
	}, map[groups.Identity]groups.Role{alice: groups.RoleAdmin})
	store.seed(groups.Group{
		ID: mustID(t, groupID), Kind: groups.KindGroup, Name: "Earlier",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{alice: groups.RoleOwner})
	store.seed(groups.Group{
		ID: mustID(t, personalID), Kind: groups.KindPersonal, Name: "Alice personal",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{alice: groups.RoleOwner})
	store.seed(groups.Group{
		ID: mustID(t, groupID3), Kind: groups.KindGroup, Name: "Bob group",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{bob: groups.RoleOwner})
	svc := newService(t, store, allowedCreator(alice))

	got, err := svc.ListGroups(context.Background(), alice)
	if err != nil {
		t.Fatalf("ListGroups: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("ListGroups returned %d groups: %+v", len(got), got)
	}
	if got[0].Group.ID.String() != groupID || got[0].Group.Name != "Earlier" || got[0].Role != groups.RoleOwner {
		t.Fatalf("first group = %+v", got[0])
	}
	if got[1].Group.ID.String() != groupID2 || got[1].Group.Name != "Later" || got[1].Role != groups.RoleAdmin {
		t.Fatalf("second group = %+v", got[1])
	}

	// Same timestamp sorts by id so the output never depends on map order.
	store.seed(groups.Group{
		ID: mustID(t, groupID3), Kind: groups.KindGroup, Name: "Same time",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{alice: groups.RoleMember})
	got, err = svc.ListGroups(context.Background(), alice)
	if err != nil {
		t.Fatalf("ListGroups: %v", err)
	}
	ids := make([]string, 0, len(got))
	for _, m := range got {
		ids = append(ids, m.Group.ID.String())
	}
	want := []string{groupID, groupID3, groupID2}
	wantSorted := append([]string(nil), want...)
	sort.Strings(wantSorted)
	if strings.Join(ids, ",") != strings.Join(wantSorted, ",") {
		t.Fatalf("same-time ids = %v, want deterministic sort %v", ids, wantSorted)
	}

	empty, err := svc.ListGroups(context.Background(), groups.Identity{Issuer: "https://idp.example/realms/canvas", Subject: "nobody"})
	if err != nil {
		t.Fatalf("ListGroups for nobody: %v", err)
	}
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty list = %#v, want non-nil empty slice", empty)
	}
}

func TestKnownStorageOutcomesArePropagatedAsDomainSentinels(t *testing.T) {
	store := newFakeStorage()
	store.seed(groups.Group{
		ID: mustID(t, groupID), Kind: groups.KindGroup, Name: "Platform",
		CreatedAt: now1, UpdatedAt: now1,
	}, map[groups.Identity]groups.Role{alice: groups.RoleOwner})
	svc := newService(t, store, allowedCreator(alice))

	// Simulate a concurrent archive winning between the service read and write.
	store.updateErr = groups.ErrArchived
	if _, err := svc.RenameGroup(context.Background(), alice, mustID(t, groupID), "Renamed"); !errors.Is(err, groups.ErrArchived) {
		t.Fatalf("rename winning race error = %v, want ErrArchived", err)
	}

	store.updateErr = groups.ErrForbidden
	if _, err := svc.RenameGroup(context.Background(), alice, mustID(t, groupID), "Renamed"); !errors.Is(err, groups.ErrForbidden) {
		t.Fatalf("rename forbidden error = %v, want ErrForbidden", err)
	}
}

func TestStorageFailuresAreNormalizedAndFailClosed(t *testing.T) {
	internal := errors.New("dial tcp 10.0.0.7:5432 secret-token")
	cases := []struct {
		name string
		run  func(*groups.Service) error
		set  func(*fakeStorage)
	}{
		{
			name: "create",
			set:  func(s *fakeStorage) { s.createErr = internal },
			run: func(s *groups.Service) error {
				_, err := s.CreateGroup(context.Background(), alice, "Platform")
				return err
			},
		},
		{
			name: "rename lookup",
			set:  func(s *fakeStorage) { s.getErr = internal },
			run: func(s *groups.Service) error {
				_, err := s.RenameGroup(context.Background(), alice, mustID(t, groupID), "Renamed")
				return err
			},
		},
		{
			name: "rename update",
			set:  func(s *fakeStorage) { s.updateErr = internal },
			run: func(s *groups.Service) error {
				_, err := s.RenameGroup(context.Background(), alice, mustID(t, groupID), "Renamed")
				return err
			},
		},
		{
			name: "archive",
			set:  func(s *fakeStorage) { s.archiveErr = internal },
			run: func(s *groups.Service) error {
				_, err := s.ArchiveGroup(context.Background(), alice, mustID(t, groupID))
				return err
			},
		},
		{
			name: "list",
			set:  func(s *fakeStorage) { s.listErr = internal },
			run: func(s *groups.Service) error {
				_, err := s.ListGroups(context.Background(), alice)
				return err
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newFakeStorage()
			store.seed(groups.Group{
				ID: mustID(t, groupID), Kind: groups.KindGroup, Name: "Platform",
				CreatedAt: now1, UpdatedAt: now1,
			}, map[groups.Identity]groups.Role{alice: groups.RoleOwner})
			svc := newService(t, store, allowedCreator(alice))
			tc.set(store)

			err := tc.run(svc)
			if !errors.Is(err, groups.ErrUnavailable) {
				t.Fatalf("error = %v, want ErrUnavailable", err)
			}
			if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "10.0.0.7") {
				t.Fatalf("error leaks storage detail: %v", err)
			}
		})
	}
}
