package tenantscope_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenantscope"
)

const testIssuer = "https://idp.test/realms/canvas"

var (
	_ httpapi.Authorizer = (*tenantscope.Scoper)(nil)

	kagentWrite = access.Kagent{Level: access.KagentWrite, MaxShare: access.ShareContribute}
)

func ident(subject string) httpapi.Identity {
	return httpapi.Identity{Issuer: testIssuer, Subject: subject}
}

func neverArchived(context.Context, tenantscope.Querier, tenant.ID) (bool, error) {
	return false, nil
}

func newScoper(t *testing.T, e env, policy provision.Policy, archive tenantscope.ArchiveCheck) *tenantscope.Scoper {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	s, err := tenantscope.New(tenantscope.Config{DB: e.app, Policy: policy, Archive: archive, CursorKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func request(id httpapi.Identity, tid tenant.ID, a access.Action) tenantscope.Request {
	return tenantscope.Request{Identity: id, Tenant: tid, Action: a, Kagent: kagentWrite}
}

func noop(context.Context, *tenantscope.Scope) error { return nil }

func wantRefusal(t *testing.T, err error, reason access.Reason) {
	t.Helper()
	var ref *tenantscope.Refusal
	if !errors.Is(err, httpapi.ErrForbidden) || !errors.As(err, &ref) || ref.Reason != reason {
		t.Fatalf("want forbidden/%s, got %v", reason, err)
	}
}

// Statements of the fixture resource. $1 is always the tenant of the scope.
const (
	insertNote = `INSERT INTO notes (tenant_id, author_id, title)
		VALUES ($1::uuid, current_setting('gateway.user_id')::uuid, $2)`
	listAll = `SELECT title FROM notes WHERE tenant_id = $1::uuid ORDER BY created_at, id`
	// listPage is keyset pagination: the position is the id of the last row.
	listPage = `SELECT id::text, title FROM notes
		WHERE tenant_id = $1::uuid
		  AND ($2::uuid IS NULL OR (created_at, id) >
		       (SELECT n.created_at, n.id FROM notes n WHERE n.tenant_id = $1::uuid AND n.id = $2::uuid))
		ORDER BY created_at, id LIMIT $3`
)

func addNotes(t *testing.T, sc *tenantscope.Scoper, id httpapi.Identity, tid tenant.ID, titles ...string) {
	t.Helper()
	err := sc.Run(context.Background(), request(id, tid, access.ActionSessionCreate), func(ctx context.Context, s *tenantscope.Scope) error {
		for _, title := range titles {
			if _, err := s.Exec(ctx, insertNote, title); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func titlesIn(ctx context.Context, s *tenantscope.Scope) ([]string, error) {
	rows, err := s.Query(ctx, listAll)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var title string
		if err := rows.Scan(&title); err != nil {
			return nil, err
		}
		out = append(out, title)
	}
	return out, rows.Err()
}

// page reads one page and returns the next cursor ("" at the end).
func page(ctx context.Context, s *tenantscope.Scope, token string, limit int) (titles []string, next string, err error) {
	var after any
	if token != "" {
		last, err := s.DecodeCursor(token)
		if err != nil {
			return nil, "", err
		}
		after = last
	}
	rows, err := s.Query(ctx, listPage, after, limit)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var lastID string
	for rows.Next() {
		var title string
		if err := rows.Scan(&lastID, &title); err != nil {
			return nil, "", err
		}
		titles = append(titles, title)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	if len(titles) == limit {
		next, err = s.EncodeCursor(lastID)
	}
	return titles, next, err
}

func TestNewRefusesAnIncompleteConfiguration(t *testing.T) {
	e := newEnv(t, 1)
	key := make([]byte, 32)
	valid := tenantscope.Config{DB: e.app, Policy: provision.PolicyBoth, Archive: neverArchived, CursorKey: key}

	tests := map[string]func(*tenantscope.Config){
		"no database":                 func(c *tenantscope.Config) { c.DB = nil },
		"no policy":                   func(c *tenantscope.Config) { c.Policy = "" },
		"unknown policy":              func(c *tenantscope.Config) { c.Policy = "Both" },
		"no archive check (issue #8)": func(c *tenantscope.Config) { c.Archive = nil },
		"short cursor key":            func(c *tenantscope.Config) { c.CursorKey = make([]byte, 31) },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			cfg := valid
			mutate(&cfg)
			if _, err := tenantscope.New(cfg); err == nil {
				t.Fatal("New accepted an incomplete configuration")
			}
		})
	}
	if _, err := tenantscope.New(valid); err != nil {
		t.Fatalf("complete configuration refused: %v", err)
	}
}

func TestTwoTabsOfOneAccountOperateInTwoTenantsWithoutCrossing(t *testing.T) {
	e := newEnv(t, 4)
	alice := e.user(t, "alice")
	personal, group := e.personal(t, alice), e.group(t, alice)
	sc := newScoper(t, e, provision.PolicyBoth, neverArchived)

	type tab struct {
		tenant tenant.ID
		title  string
		seen   []string
		err    error
	}
	tabs := []*tab{{tenant: personal, title: "personal note"}, {tenant: group, title: "group note"}}

	// Both transactions stay open at the same time: each has written and none
	// has committed when either reads.
	written, release := make(chan struct{}, len(tabs)), make(chan struct{})
	var wg sync.WaitGroup
	for _, tb := range tabs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var once sync.Once
			signal := func() { once.Do(func() { written <- struct{}{} }) }
			defer signal() // a failing tab must not leave the test waiting
			tb.err = sc.Run(context.Background(), request(ident("alice"), tb.tenant, access.ActionSessionCreate),
				func(ctx context.Context, s *tenantscope.Scope) error {
					if _, err := s.Exec(ctx, insertNote, tb.title); err != nil {
						return err
					}
					signal()
					select {
					case <-release:
					case <-time.After(10 * time.Second):
						return errors.New("the other tab never wrote")
					}
					var err error
					tb.seen, err = titlesIn(ctx, s)
					return err
				})
		}()
	}
	for range tabs {
		<-written
	}
	close(release)
	wg.Wait()

	for _, tb := range tabs {
		if tb.err != nil {
			t.Fatalf("tab of %s: %v", tb.tenant, tb.err)
		}
		if !slices.Equal(tb.seen, []string{tb.title}) {
			t.Errorf("tab of %s saw %q, want only its own note", tb.tenant, tb.seen)
		}
	}
	var stored int
	if err := e.admin.QueryRow(`SELECT count(*) FROM notes n WHERE n.tenant_id = $1::uuid AND n.title = 'personal note'
		OR n.tenant_id = $2::uuid AND n.title = 'group note'`, personal.String(), group.String()).Scan(&stored); err != nil || stored != 2 {
		t.Fatalf("each note must be committed in its own tenant: %d, %v", stored, err)
	}
}

func TestReusedConnectionRevealsNothingInAnotherTenant(t *testing.T) {
	e := newEnv(t, 1) // one connection: every request and the raw queries reuse it
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	ta, tb := e.group(t, alice), e.group(t, bob)
	sc := newScoper(t, e, provision.PolicyGroups, neverArchived)
	addNotes(t, sc, ident("alice"), ta, "alice secret")
	addNotes(t, sc, ident("bob"), tb, "bob note")

	// The connection that just served tenant A keeps no tenant.
	var visible int
	if err := e.app.QueryRow(`SELECT count(*) FROM notes`).Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("a raw query on the reused connection saw %d notes, err=%v", visible, err)
	}
	var leftover sql.NullString
	if err := e.app.QueryRow(`SELECT current_setting('gateway.tenant_id', true)`).Scan(&leftover); err != nil || leftover.String != "" {
		t.Fatalf("tenant setting survived the request: %q, %v", leftover.String, err)
	}

	// A statement that carries the placeholder but forgets its filter still
	// returns only the tenant of the scope: PostgreSQL enforces the boundary.
	err := sc.Run(context.Background(), request(ident("bob"), tb, access.ActionSessionList), func(ctx context.Context, s *tenantscope.Scope) error {
		rows, err := s.Query(ctx, `SELECT title FROM notes WHERE $1::uuid IS NOT NULL`)
		if err != nil {
			return err
		}
		defer rows.Close()
		var got []string
		for rows.Next() {
			var title string
			if err := rows.Scan(&title); err != nil {
				return err
			}
			got = append(got, title)
		}
		if !slices.Equal(got, []string{"bob note"}) {
			t.Errorf("unfiltered statement returned %q", got)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestScopeIsUnusableOnceTheRequestEnds(t *testing.T) {
	e := newEnv(t, 2)
	alice := e.user(t, "alice")
	tid := e.group(t, alice)
	sc := newScoper(t, e, provision.PolicyGroups, neverArchived)
	addNotes(t, sc, ident("alice"), tid, "kept")

	var kept *tenantscope.Scope
	var rows *sql.Rows
	err := sc.Run(context.Background(), request(ident("alice"), tid, access.ActionSessionList), func(ctx context.Context, s *tenantscope.Scope) error {
		kept = s
		var err error
		rows, err = s.Query(ctx, listAll)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	if rows.Next() {
		t.Error("a cursor opened in the request still yields rows after it")
	}
	ctx := context.Background()
	if _, err := kept.Query(ctx, listAll); !errors.Is(err, tenantscope.ErrScopeClosed) {
		t.Errorf("Query on a closed scope: %v", err)
	}
	if _, err := kept.Exec(ctx, insertNote, "late"); !errors.Is(err, tenantscope.ErrScopeClosed) {
		t.Errorf("Exec on a closed scope: %v", err)
	}
	if _, err := kept.EncodeCursor("x"); !errors.Is(err, tenantscope.ErrScopeClosed) {
		t.Errorf("EncodeCursor on a closed scope: %v", err)
	}
}

func TestStatementsAlwaysCarryTheScopeTenant(t *testing.T) {
	e := newEnv(t, 2)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	ta, tb := e.group(t, alice), e.group(t, bob)
	sc := newScoper(t, e, provision.PolicyGroups, neverArchived)
	addNotes(t, sc, ident("bob"), tb, "bob note")

	var bobNote string
	if err := e.admin.QueryRow(`SELECT id::text FROM notes WHERE tenant_id = $1::uuid`, tb.String()).Scan(&bobNote); err != nil {
		t.Fatal(err)
	}

	err := sc.Run(context.Background(), request(ident("alice"), ta, access.ActionSessionCreate), func(ctx context.Context, s *tenantscope.Scope) error {
		if _, err := s.Query(ctx, `SELECT 1`); !errors.Is(err, tenantscope.ErrNoTenantFilter) {
			t.Errorf("a statement without $1 must be refused, got %v", err)
		}
		var one int
		if err := s.QueryRow(ctx, []any{&one}, `SELECT 1`); !errors.Is(err, tenantscope.ErrNoTenantFilter) {
			t.Errorf("QueryRow without $1 must be refused, got %v", err)
		}

		// A resource of another tenant cannot be referenced: the composite
		// reference (tenant_id, note_id) has no such pair.
		_, err := s.Exec(ctx, `INSERT INTO note_items (tenant_id, note_id, body) VALUES ($1::uuid, $2::uuid, 'x')`, bobNote)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23503" {
			t.Errorf("cross-tenant reference: want foreign key violation, got %v", err)
		}
		return errors.New("rollback after the expected violation")
	})
	if err == nil {
		t.Fatal("the request must report the error it returned")
	}
}

func TestRequestCommitsOnSuccessAndRollsBackOnError(t *testing.T) {
	e := newEnv(t, 2)
	alice := e.user(t, "alice")
	tid := e.group(t, alice)
	sc := newScoper(t, e, provision.PolicyGroups, neverArchived)
	boom := errors.New("boom")

	err := sc.Run(context.Background(), request(ident("alice"), tid, access.ActionSessionCreate), func(ctx context.Context, s *tenantscope.Scope) error {
		if _, err := s.Exec(ctx, insertNote, "rolled back"); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Run must return the callback error, got %v", err)
	}
	addNotes(t, sc, ident("alice"), tid, "committed")

	var got []string
	err = sc.Run(context.Background(), request(ident("alice"), tid, access.ActionSessionList), func(ctx context.Context, s *tenantscope.Scope) error {
		var err error
		got, err = titlesIn(ctx, s)
		return err
	})
	if err != nil || !slices.Equal(got, []string{"committed"}) {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestCursorsPageOneTenantAndAreUselessInAnother(t *testing.T) {
	e := newEnv(t, 2)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	ta := e.group(t, alice)
	tb := e.group(t, bob)
	e.join(t, ta, bob, access.RoleMember)
	e.join(t, tb, alice, access.RoleMember) // alice also belongs to B
	sc := newScoper(t, e, provision.PolicyGroups, neverArchived)
	// Interleaved inserts: the two tenants share the same time range.
	addNotes(t, sc, ident("alice"), ta, "a1")
	addNotes(t, sc, ident("bob"), tb, "b1")
	addNotes(t, sc, ident("alice"), ta, "a2", "a3")
	addNotes(t, sc, ident("bob"), tb, "b2", "b3")
	addNotes(t, sc, ident("alice"), ta, "a4", "a5")

	var all []string
	var cursorA string
	err := sc.Run(context.Background(), request(ident("alice"), ta, access.ActionSessionList), func(ctx context.Context, s *tenantscope.Scope) error {
		token := ""
		for {
			titles, next, err := page(ctx, s, token, 2)
			if err != nil {
				return err
			}
			all = append(all, titles...)
			if cursorA == "" {
				cursorA = next
			}
			if next == "" {
				return nil
			}
			token = next
		}
	})
	if err != nil || !slices.Equal(all, []string{"a1", "a2", "a3", "a4", "a5"}) {
		t.Fatalf("paging tenant A: got %q, %v", all, err)
	}

	tests := map[string]struct {
		id     httpapi.Identity
		tenant tenant.ID
		token  string
	}{
		"same account, other tenant":         {ident("alice"), tb, cursorA},
		"other account, same tenant":         {ident("bob"), ta, cursorA},
		"tampered token":                     {ident("alice"), ta, cursorA[:len(cursorA)-2] + "AA"},
		"not a token":                        {ident("alice"), ta, "!!"},
		"empty position is not a first page": {ident("alice"), ta, "AAAA"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			err := sc.Run(context.Background(), request(tc.id, tc.tenant, access.ActionSessionList), func(ctx context.Context, s *tenantscope.Scope) error {
				_, err := s.DecodeCursor(tc.token)
				return err
			})
			if !errors.Is(err, tenantscope.ErrInvalidCursor) {
				t.Fatalf("want ErrInvalidCursor, got %v", err)
			}
		})
	}
}

func TestCacheIsKeyedByTenantAndAccountAndNeedsAnOpenScope(t *testing.T) {
	e := newEnv(t, 2)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	ta, tb := e.group(t, alice), e.group(t, alice)
	e.join(t, ta, bob, access.RoleMember)
	sc := newScoper(t, e, provision.PolicyGroups, neverArchived)
	cache, err := tenantscope.NewCache[[]string](8)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	with := func(id httpapi.Identity, tid tenant.ID, fn func(*tenantscope.Scope)) {
		t.Helper()
		if err := sc.Run(ctx, request(id, tid, access.ActionSessionList), func(_ context.Context, s *tenantscope.Scope) error {
			fn(s)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	var kept *tenantscope.Scope
	with(ident("alice"), ta, func(s *tenantscope.Scope) { kept = s; cache.Set(s, "list", []string{"A for alice"}) })

	with(ident("alice"), tb, func(s *tenantscope.Scope) {
		if v, ok := cache.Get(s, "list"); ok {
			t.Errorf("tenant B read tenant A's entry %q", v)
		}
		cache.Set(s, "list", []string{"B for alice"})
	})
	with(ident("bob"), ta, func(s *tenantscope.Scope) {
		if v, ok := cache.Get(s, "list"); ok {
			t.Errorf("bob read alice's entry %q", v)
		}
	})
	with(ident("alice"), ta, func(s *tenantscope.Scope) {
		if v, ok := cache.Get(s, "list"); !ok || !slices.Equal(v, []string{"A for alice"}) {
			t.Errorf("alice lost her own entry: %q, %v", v, ok)
		}
		cache.Invalidate(s)
		if _, ok := cache.Get(s, "list"); ok {
			t.Error("Invalidate left an entry of the tenant")
		}
	})
	with(ident("alice"), tb, func(s *tenantscope.Scope) {
		if _, ok := cache.Get(s, "list"); !ok {
			t.Error("invalidating tenant A dropped tenant B's entry")
		}
	})

	if _, ok := cache.Get(kept, "list"); ok {
		t.Error("a scope kept after its request still reads the cache")
	}
	cache.Set(kept, "late", []string{"x"})
	with(ident("alice"), ta, func(s *tenantscope.Scope) {
		if _, ok := cache.Get(s, "late"); ok {
			t.Error("a closed scope stored an entry")
		}
	})
}

func TestCacheIsBounded(t *testing.T) {
	e := newEnv(t, 1)
	alice := e.user(t, "alice")
	tid := e.group(t, alice)
	sc := newScoper(t, e, provision.PolicyGroups, neverArchived)
	cache, err := tenantscope.NewCache[int](2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tenantscope.NewCache[int](0); err == nil {
		t.Error("a cache without capacity must be refused")
	}

	err = sc.Run(context.Background(), request(ident("alice"), tid, access.ActionSessionList), func(_ context.Context, s *tenantscope.Scope) error {
		cache.Set(s, "1", 1)
		cache.Set(s, "2", 2)
		cache.Set(s, "3", 3)
		if _, ok := cache.Get(s, "1"); ok {
			t.Error("the oldest entry should have been evicted")
		}
		for _, k := range []string{"2", "3"} {
			if _, ok := cache.Get(s, k); !ok {
				t.Errorf("entry %s evicted too early", k)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestMembershipIsReadFromPostgreSQLOnEveryRequest(t *testing.T) {
	e := newEnv(t, 2)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	tid := e.group(t, alice)
	e.join(t, tid, bob, access.RoleMember)
	sc := newScoper(t, e, provision.PolicyGroups, neverArchived)
	ctx := context.Background()
	create := request(ident("bob"), tid, access.ActionSessionCreate)

	if err := sc.Run(ctx, create, noop); err != nil {
		t.Fatalf("member refused: %v", err)
	}
	if _, err := e.admin.Exec(`UPDATE memberships SET role = 'reader' WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		tid.String(), bob.String()); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, sc.Run(ctx, create, noop), access.ReasonRoleNotPermitted)

	if _, err := e.admin.Exec(`DELETE FROM memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`,
		tid.String(), bob.String()); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, sc.Run(ctx, request(ident("bob"), tid, access.ActionTenantView), noop), access.ReasonNotMember)
}

func TestAccessDecisionIsReusedAndFailsClosed(t *testing.T) {
	e := newEnv(t, 2)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	erin, carol, dave := e.user(t, "erin"), e.user(t, "carol"), e.user(t, "dave")
	personalA := e.personal(t, alice)
	g1, g2 := e.group(t, alice), e.group(t, bob)
	e.join(t, g1, erin, access.RoleAdmin)
	e.join(t, g1, carol, access.RoleReader)
	e.join(t, g1, dave, access.RoleMember)
	sc := newScoper(t, e, provision.PolicyBoth, neverArchived)
	ctx := context.Background()
	missing, _ := tenant.Parse("11111111-1111-4111-8111-111111111111")

	tests := []struct {
		name string
		req  tenantscope.Request
		want access.Reason // "" means allowed
	}{
		{"owner reads own personal tenant", request(ident("alice"), personalA, access.ActionSessionList), ""},
		{"another account in a personal tenant", request(ident("bob"), personalA, access.ActionTenantView), access.ReasonNotMember},
		{"admin of group 1 in group 2", request(ident("erin"), g2, access.ActionTenantView), access.ReasonNotMember},
		{"admin of group 1 in a personal tenant", request(ident("erin"), personalA, access.ActionTenantView), access.ReasonNotMember},
		{"admin acts as admin in its own group", request(ident("erin"), g1, access.ActionTenantRename), ""},
		{"reader cannot create", request(ident("carol"), g1, access.ActionSessionCreate), access.ReasonRoleNotPermitted},
		{"member can create", request(ident("dave"), g1, access.ActionSessionCreate), ""},
		{"unknown account", request(ident("mallory"), g1, access.ActionTenantView), access.ReasonNotMember},
		{"tenant that does not exist", request(ident("alice"), missing, access.ActionTenantView), access.ReasonNotMember},
		{"blank issuer", request(httpapi.Identity{Subject: "alice"}, g1, access.ActionTenantView), access.ReasonInvalidActor},
		{"zero tenant", request(ident("alice"), tenant.ID{}, access.ActionTenantView), access.ReasonTenantMismatch},
		{"unknown action", request(ident("alice"), g1, "tenant.destroy"), access.ReasonUnknownAction},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			err := sc.Run(ctx, tc.req, func(context.Context, *tenantscope.Scope) error { called = true; return nil })
			if tc.want == "" {
				if err != nil || !called {
					t.Fatalf("want allowed, got %v (called=%v)", err, called)
				}
				return
			}
			wantRefusal(t, err, tc.want)
			if called {
				t.Fatal("the request ran although it was refused")
			}
		})
	}

	t.Run("kagent unavailable is a service failure, never a fallback", func(t *testing.T) {
		req := request(ident("dave"), g1, access.ActionSessionCreate)
		req.Kagent = access.Kagent{} // zero value: unavailable
		err := sc.Run(ctx, req, func(context.Context, *tenantscope.Scope) error {
			t.Fatal("ran without kagent")
			return nil
		})
		if !errors.Is(err, httpapi.ErrUnavailable) {
			t.Fatalf("want unavailable, got %v", err)
		}
	})
}

func TestPolicySelectsWhichTenantKindsAreReachable(t *testing.T) {
	e := newEnv(t, 2)
	alice := e.user(t, "alice")
	personal, group := e.personal(t, alice), e.group(t, alice)
	ctx := context.Background()

	tests := []struct {
		policy                      provision.Policy
		personalAllowed, grpAllowed bool
	}{
		{provision.PolicyPersonal, true, false},
		{provision.PolicyGroups, false, true},
		{provision.PolicyBoth, true, true},
	}
	for _, tc := range tests {
		t.Run(string(tc.policy), func(t *testing.T) {
			sc := newScoper(t, e, tc.policy, neverArchived)
			for _, c := range []struct {
				name    string
				tid     tenant.ID
				allowed bool
			}{{"personal", personal, tc.personalAllowed}, {"group", group, tc.grpAllowed}} {
				err := sc.Run(ctx, request(ident("alice"), c.tid, access.ActionTenantView), noop)
				if c.allowed && err != nil {
					t.Errorf("%s tenant refused: %v", c.name, err)
				}
				if !c.allowed {
					wantRefusal(t, err, tenantscope.ReasonPolicyExcluded)
				}
			}
		})
	}

	var kept int
	if err := e.admin.QueryRow(`SELECT count(*) FROM tenants`).Scan(&kept); err != nil || kept != 2 {
		t.Fatalf("a policy must never delete data: %d tenants, %v", kept, err)
	}
}

func TestArchiveCheckIsMandatoryAndFailsClosed(t *testing.T) {
	e := newEnv(t, 2)
	alice := e.user(t, "alice")
	e.user(t, "bob") // an account with no membership anywhere
	personal, group := e.personal(t, alice), e.group(t, alice)
	ctx := context.Background()

	var calls []tenant.ID
	archived := map[tenant.ID]bool{}
	var failure error
	check := func(ctx context.Context, q tenantscope.Querier, tid tenant.ID) (bool, error) {
		calls = append(calls, tid)
		var one int
		if err := q.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil { // the transaction is usable
			return false, err
		}
		return archived[tid], failure
	}
	sc := newScoper(t, e, provision.PolicyBoth, check)

	if err := sc.Run(ctx, request(ident("alice"), group, access.ActionTenantRename), noop); err != nil {
		t.Fatalf("active group: %v", err)
	}

	archived[group] = true
	if err := sc.Run(ctx, request(ident("alice"), group, access.ActionTenantView), noop); err != nil {
		t.Fatalf("an archived group stays viewable: %v", err)
	}
	wantRefusal(t, sc.Run(ctx, request(ident("alice"), group, access.ActionSessionCreate), noop), access.ReasonTenantArchived)

	failure = errors.New("archive source down")
	called := false
	err := sc.Run(ctx, request(ident("alice"), group, access.ActionTenantView), func(context.Context, *tenantscope.Scope) error {
		called = true
		return nil
	})
	if !errors.Is(err, httpapi.ErrUnavailable) || called {
		t.Fatalf("a failing archive check must refuse with unavailable, got %v (called=%v)", err, called)
	}
	if !errors.Is(err, failure) {
		t.Error("the cause must stay reachable for the operator")
	}
	if msg := err.Error(); msg != httpapi.ErrUnavailable.Error() {
		t.Errorf("the error text must not carry the cause, got %q", msg)
	}

	calls = nil
	if err := sc.Run(ctx, request(ident("alice"), personal, access.ActionTenantView), noop); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, sc.Run(ctx, request(ident("bob"), group, access.ActionTenantView), noop), access.ReasonNotMember)
	if len(calls) != 0 {
		t.Errorf("the archive source must not be asked for personal tenants or non members, asked for %v", calls)
	}
}

func TestAuthorizeAnswersTheHTTPAuthorizerContract(t *testing.T) {
	e := newEnv(t, 2)
	alice, bob := e.user(t, "alice"), e.user(t, "bob")
	ta, tb := e.group(t, alice), e.group(t, bob)
	sc := newScoper(t, e, provision.PolicyGroups, neverArchived)
	ctx := context.Background()

	if err := sc.Authorize(ctx, ident("alice"), ta); err != nil {
		t.Fatalf("member refused: %v", err)
	}
	if err := sc.Authorize(ctx, ident("alice"), tb); !errors.Is(err, httpapi.ErrForbidden) {
		t.Fatalf("non member: want forbidden, got %v", err)
	}
	e.app.Close() // the database is gone: no answer is not an allowance
	if err := sc.Authorize(ctx, ident("alice"), ta); !errors.Is(err, httpapi.ErrUnavailable) {
		t.Fatalf("database down: want unavailable, got %v", err)
	}
}

func TestCacheRefilledBeforeCommit(t *testing.T) {
	e := newEnv(t, 2)
	id := ident("alice")
	team := e.group(t, e.user(t, "alice"))
	sc := newScoper(t, e, provision.PolicyGroups, neverArchived)
	cache, err := tenantscope.NewCache[[]string](2)
	if err != nil {
		t.Fatal(err)
	}
	read := request(id, team, access.ActionSessionList)
	err = sc.Run(context.Background(), request(id, team, access.ActionSessionCreate), func(ctx context.Context, w *tenantscope.Scope) error {
		if _, err := w.Exec(ctx, insertNote, "new"); err != nil {
			return err
		}
		cache.Invalidate(w)
		cache.Invalidate(w) // repeat invalidation must release with this one scope
		pending, err := titlesIn(ctx, w)
		if err != nil {
			return err
		}
		cache.Set(w, "notes", pending)
		return sc.Run(ctx, read, func(ctx context.Context, r *tenantscope.Scope) error {
			if _, ok := cache.Get(r, "notes"); ok {
				t.Error("uncommitted value visible through cache")
			}
			before, err := titlesIn(ctx, r)
			if err != nil {
				return err
			}
			if len(before) != 0 {
				t.Fatal("uncommitted note visible")
			}
			cache.Set(r, "notes", before)
			if _, ok := cache.Get(r, "notes"); ok {
				t.Error("refill visible while invalidation pending")
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	err = sc.Run(context.Background(), read, func(ctx context.Context, r *tenantscope.Scope) error {
		if v, ok := cache.Get(r, "notes"); ok && !slices.Equal(v, []string{"new"}) {
			t.Error("stale refill survived commit")
		}
		after, err := titlesIn(ctx, r)
		if !slices.Equal(after, []string{"new"}) {
			t.Error("missing committed note")
		}
		cache.Set(r, "notes", after)
		if _, ok := cache.Get(r, "notes"); !ok {
			t.Error("cache still blocked after commit")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestBoundedScopeAndEmptyCursor(t *testing.T) {
	e := newEnv(t, 1)
	team := e.group(t, e.user(t, "alice"))
	sc := newScoper(t, e, provision.PolicyGroups, neverArchived)
	err := sc.Run(context.Background(), request(ident("alice"), team, access.ActionSessionList), func(ctx context.Context, s *tenantscope.Scope) error {
		if end, ok := ctx.Deadline(); !ok || time.Until(end) > 10*time.Second {
			t.Error("unbounded scope")
		}
		if _, err := s.EncodeCursor(""); !errors.Is(err, tenantscope.ErrInvalidCursor) {
			t.Error("signed empty position")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCacheWaitsForLastInvalidatingScopeOnRollback(t *testing.T) {
	e := newEnv(t, 2)
	id := ident("alice")
	team := e.group(t, e.user(t, "alice"))
	sc := newScoper(t, e, provision.PolicyGroups, neverArchived)
	cache, err := tenantscope.NewCache[int](1)
	if err != nil {
		t.Fatal(err)
	}
	req := request(id, team, access.ActionSessionList)
	abort := errors.New("abort")
	err = sc.Run(context.Background(), req, func(ctx context.Context, w *tenantscope.Scope) error {
		cache.Invalidate(w)
		if err := sc.Run(ctx, req, func(_ context.Context, w2 *tenantscope.Scope) error {
			cache.Invalidate(w2)
			return nil
		}); err != nil {
			return err
		}
		if err := sc.Run(ctx, req, func(_ context.Context, r *tenantscope.Scope) error {
			cache.Set(r, "count", 1)
			if _, ok := cache.Get(r, "count"); ok {
				t.Error("early refill after only one writer committed")
			}
			return nil
		}); err != nil {
			return err
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if err := sc.Run(context.Background(), req, func(_ context.Context, r *tenantscope.Scope) error {
		cache.Set(r, "count", 2)
		if n, ok := cache.Get(r, "count"); !ok || n != 2 {
			t.Error("rollback did not restore cache fills")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
