package httpaudit_test

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/httpaudit"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
)

func ids(l listJSON) []string {
	out := make([]string, len(l.Events))
	for i, e := range l.Events {
		out[i] = e.ID
	}
	return out
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestConstructorRefusesAnIncompleteConfiguration(t *testing.T) {
	db, err := sql.Open("pgx", "postgres://nobody@127.0.0.1:1/none") // never dialed
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ret, _ := audit.NewRetention(90 * 24 * time.Hour)
	zeroFromEmpty, err := audit.ParseRetentionDays("")
	if err != nil {
		t.Fatal(err)
	}
	good := httpaudit.Config{DB: db, Sessions: &sessions{}, Policy: provision.PolicyGroups, Retention: ret, CursorKey: cursorKey}
	if _, err := httpaudit.NewPostgres(good); err != nil {
		t.Fatalf("a complete configuration is refused: %v", err)
	}
	for name, mod := range map[string]func(*httpaudit.Config){
		"no database":              func(c *httpaudit.Config) { c.DB = nil },
		"no sessions":              func(c *httpaudit.Config) { c.Sessions = nil },
		"no policy":                func(c *httpaudit.Config) { c.Policy = "" },
		"policy with another case": func(c *httpaudit.Config) { c.Policy = "Groups" },
		"zero retention":           func(c *httpaudit.Config) { c.Retention = audit.Retention{} },
		"retention of an empty setting": func(c *httpaudit.Config) {
			c.Retention = zeroFromEmpty
		},
		"no key":    func(c *httpaudit.Config) { c.CursorKey = nil },
		"short key": func(c *httpaudit.Config) { c.CursorKey = []byte("too short") },
	} {
		t.Run(name, func(t *testing.T) {
			c := good
			mod(&c)
			if h, err := httpaudit.NewPostgres(c); err == nil || h != nil {
				t.Fatalf("NewPostgres = (%v, %v), want a refusal and no handler", h, err)
			}
		})
	}
}

func TestAdministratorsReadTheJournalOfTheirTenantOnly(t *testing.T) {
	e := newEnv(t)
	e.world()
	a1 := e.seed(tenantA, alice, audit.Operation(access.ActionMembershipAdd), t0.Add(-3*time.Hour))
	a2 := e.seed(tenantA, bob, audit.Operation(access.ActionTenantRename), t0.Add(-2*time.Hour))
	b1 := e.seed(tenantB, erin, audit.Operation(access.ActionMembershipAdd), t0.Add(-1*time.Hour))

	for _, who := range []string{alice, bob, frank} { // owner and admins
		r := e.get(path(tenantA, ""), who)
		l := e.list(r)
		if l.TenantID != tenantA {
			t.Errorf("%s: tenant_id = %s", who[:4], l.TenantID)
		}
		got := map[string]bool{}
		for _, id := range ids(l) {
			got[id] = true
		}
		if !got[a1] || !got[a2] {
			t.Errorf("%s does not see the events of its tenant: %v", who[:4], ids(l))
		}
		if got[b1] {
			t.Errorf("%s sees an event of another tenant", who[:4])
		}
		// Whatever is returned belongs to tenant A in the database.
		inA := map[string]bool{}
		for _, s := range e.journal(tenantA) {
			inA[s.ID] = true
		}
		for id := range got {
			if !inA[id] {
				t.Errorf("%s was served event %s which is not stored in tenant A", who[:4], id)
			}
		}
		for _, body := range []string{string(r.body)} {
			if strings.Contains(body, "idp.test") || strings.Contains(body, "sub-") {
				t.Errorf("the answer carries an OIDC identity: %s", body)
			}
		}
		if r.header.Get("Cache-Control") != "no-store" || r.header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("headers = %v", r.header)
		}
	}

	// An administrator of A and B reads B as the journal of B, never mixed.
	l := e.list(e.get(path(tenantB, ""), bob))
	if l.TenantID != tenantB {
		t.Fatalf("tenant_id = %s", l.TenantID)
	}
	for _, id := range ids(l) {
		if id == a1 || id == a2 {
			t.Fatalf("the journal of B carries an event of A: %s", id)
		}
	}
}

func TestEveryRefusalIsTheSame403AndIsTraced(t *testing.T) {
	cases := []struct {
		name   string
		prep   func(e *env)
		tenant string
		as     string
		reason access.Reason
	}{
		{"member", nil, tenantA, carol, access.ReasonRoleNotPermitted},
		{"reader", nil, tenantA, dave, access.ReasonRoleNotPermitted},
		{"admin of another tenant", nil, tenantB, frank, access.ReasonNotMember},
		{"owner of another tenant", nil, tenantA, erin, access.ReasonNotMember},
		{"unknown tenant", nil, ghostT, bob, access.ReasonInvalidTenant},
		{"personal tenant, by its owner", nil, tenantP, alice, access.ReasonPersonalPrivate},
		{"personal tenant, by someone else", nil, tenantP, bob, access.ReasonPersonalPrivate},
		{"archived group, by its owner", func(e *env) { e.archive(tenantA) }, tenantA, alice, access.ReasonTenantArchived},
		{"archived group, by an admin", func(e *env) { e.archive(tenantB) }, tenantB, bob, access.ReasonTenantArchived},
	}
	var first *problemJSON
	var firstName string
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.world()
			e.seed(c.tenant, alice, audit.Operation(access.ActionMembershipAdd), t0.Add(-time.Hour)) // something to leak
			if c.prep != nil {
				c.prep(e)
			}
			before := len(e.journal(c.tenant))
			r := e.get(path(c.tenant, ""), c.as)
			if r.status != http.StatusForbidden {
				t.Fatalf("status = %d, want 403: %s", r.status, r.body)
			}
			p := e.problem(r)
			if p.Code != "forbidden" {
				t.Fatalf("problem = %+v", p)
			}
			if strings.Contains(string(r.body), `"events"`) || strings.Contains(string(r.body), c.tenant) {
				t.Fatalf("the refusal says more than it should: %s", r.body)
			}
			norm := p
			norm.RequestID = ""
			if first == nil {
				first, firstName = &norm, c.name
			} else if norm != *first {
				t.Fatalf("refusal differs from %q: %+v vs %+v", firstName, norm, *first)
			}

			j := e.journal(c.tenant)
			if len(j) != before+1 {
				t.Fatalf("the refusal wrote %d events, want 1", len(j)-before)
			}
			got := j[len(j)-1]
			want := stored{Actor: c.as, Corr: p.RequestID, Op: "audit.read", Outcome: "deny", Reason: string(c.reason), ResType: "audit_log", ResID: c.tenant}
			got.ID = ""
			if got != want {
				t.Fatalf("traced event = %+v, want %+v", got, want)
			}
		})
	}
}

func TestARefusalIsNotWrittenInTheJournalOfTheRequestersTenant(t *testing.T) {
	e := newEnv(t)
	e.world()
	nA := len(e.journal(tenantA))
	if r := e.get(path(tenantB, ""), frank); r.status != http.StatusForbidden { // frank administers A, not B
		t.Fatalf("status = %d", r.status)
	}
	if len(e.journal(tenantA)) != nA {
		t.Fatal("a cross tenant attempt was written in the journal of the requester's own tenant")
	}
	// The owners of the targeted tenant see the attempt.
	l := e.list(e.get(path(tenantB, "outcome=deny"), erin))
	var seen bool
	for _, ev := range l.Events {
		seen = seen || (ev.ActorID == frank && ev.Operation == "audit.read" && ev.Reason == "not_member")
	}
	if !seen {
		t.Fatalf("the owner of B does not see the attempt: %+v", l.Events)
	}
}

func TestAReadIsTracedBeforeItsDataIsReturned(t *testing.T) {
	e := newEnv(t)
	e.world()
	r := e.get(path(tenantA, ""), bob)
	l := e.list(r)
	rid := r.header.Get("X-Request-Id")
	j := e.journal(tenantA)
	last := j[len(j)-1]
	if last.Actor != bob || last.Op != "audit.read" || last.Outcome != "allow" || last.Reason != "allowed" ||
		last.ResType != "audit_log" || last.ResID != tenantA || last.Corr != rid {
		t.Fatalf("trace = %+v (request id %s)", last, rid)
	}
	if len(l.Events) == 0 || l.Events[0].ID != last.ID {
		t.Fatalf("the read does not see its own trace first: %+v", l.Events)
	}
	// The correlation id is the server's, not the client's.
	r = e.do(http.MethodGet, path(tenantA, ""), bob, map[string]string{"X-Request-Id": "deadbeefdeadbeefdeadbeef", "X-Correlation-Id": "deadbeefdeadbeefdeadbeef"})
	if rid2 := r.header.Get("X-Request-Id"); rid2 == "deadbeefdeadbeefdeadbeef" || rid2 == rid {
		t.Fatalf("request id = %q", rid2)
	}
	for _, s := range e.journal(tenantA) {
		if strings.HasPrefix(s.Corr, "deadbeef") {
			t.Fatal("a client supplied correlation id reached the journal")
		}
	}
}

func TestMembershipsAreReadAgainAtEveryRequest(t *testing.T) {
	e := newEnv(t)
	e.world()
	want := func(step string, status int) {
		t.Helper()
		if r := e.get(path(tenantA, ""), bob); r.status != status {
			t.Fatalf("%s: status = %d, want %d: %s", step, r.status, status, r.body)
		}
	}
	want("admin", 200)
	e.role(tenantA, bob, access.RoleMember)
	want("demoted to member", 403)
	e.role(tenantA, bob, access.RoleAdmin)
	want("admin again", 200)
	e.unmember(tenantA, bob)
	want("removed", 403)
	e.role(tenantA, bob, access.RoleOwner)
	want("owner", 200)
	e.archive(tenantA)
	want("group archived", 403)
}

func TestTheAccountPolicyGatesTheRoute(t *testing.T) {
	for _, c := range []struct {
		policy             provision.Policy
		group, personal    int
		groupReason        string
		wantPersonalReason string
	}{
		{provision.PolicyPersonal, 403, 403, "personal_tenant_unsupported", "personal_tenant_unsupported"},
		{provision.PolicyGroups, 200, 403, "", "personal_tenant_private"},
		{provision.PolicyBoth, 200, 403, "", "personal_tenant_private"},
	} {
		t.Run(string(c.policy), func(t *testing.T) {
			e := newEnv(t, func(o *options) { o.policy = c.policy })
			e.world()
			if r := e.get(path(tenantA, ""), alice); r.status != c.group {
				t.Fatalf("group: status = %d, want %d", r.status, c.group)
			}
			if c.groupReason != "" {
				j := e.journal(tenantA)
				if j[len(j)-1].Reason != c.groupReason || j[len(j)-1].Outcome != "deny" {
					t.Fatalf("trace = %+v", j[len(j)-1])
				}
			}
			if r := e.get(path(tenantP, ""), alice); r.status != c.personal {
				t.Fatalf("personal: status = %d, want %d", r.status, c.personal)
			}
			j := e.journal(tenantP)
			if got := j[len(j)-1].Reason; got != c.wantPersonalReason {
				t.Fatalf("personal reason = %s, want %s", got, c.wantPersonalReason)
			}
		})
	}
}

func TestIdentityComesFromTheServerSideSessionOnly(t *testing.T) {
	e := newEnv(t)
	e.world()
	total := e.total()

	r := e.get(path(tenantA, ""), "")
	if r.status != 401 || e.problem(r).Code != "unauthenticated" || r.header.Get("WWW-Authenticate") == "" {
		t.Fatalf("no session: %d %s %v", r.status, r.body, r.header)
	}
	r = e.get(path(tenantA, ""), ghost)
	if r.status != 401 {
		t.Fatalf("session without account: %d %s", r.status, r.body)
	}
	e.sessions.fail(httpapi.ErrUnavailable)
	if r = e.get(path(tenantA, ""), bob); r.status != 503 || e.problem(r).Code != "unavailable" {
		t.Fatalf("session layer down: %d %s", r.status, r.body)
	}
	e.sessions.fail(errors.New("boom"))
	if r = e.get(path(tenantA, ""), bob); r.status != 503 {
		t.Fatalf("session layer error: %d %s", r.status, r.body)
	}
	e.sessions.fail(nil)
	if e.total() != total {
		t.Fatal("an unauthenticated request wrote in the journal")
	}

	// A member cannot become an administrator by naming one.
	forged := map[string]string{
		"X-User-Id": bob, "X-Actor": bob, "X-Forwarded-User": bob, "X-Tenant-Id": tenantA,
		"Authorization": "Bearer " + bob, "Cookie": "user=" + bob,
	}
	r = e.do(http.MethodGet, path(tenantA, ""), carol, forged)
	if r.status != 403 {
		t.Fatalf("forged headers: status = %d: %s", r.status, r.body)
	}
	j := e.journal(tenantA)
	if last := j[len(j)-1]; last.Actor != carol || last.Outcome != "deny" {
		t.Fatalf("the refusal was attributed to %+v", last)
	}
}

func TestPathAndMethod(t *testing.T) {
	e := newEnv(t)
	e.world()
	for _, bad := range []string{"not-a-uuid", strings.ToUpper(tenantA), "00000000-0000-0000-0000-000000000000", tenantA + "x"} {
		if r := e.get(path(bad, ""), bob); r.status != 400 || e.problem(r).Code != "invalid_tenant" {
			t.Errorf("tenant %q: %d %s", bad, r.status, r.body)
		}
		if r := e.get(path(bad, ""), ""); r.status != 401 {
			t.Errorf("tenant %q without session: %d", bad, r.status)
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions} {
		r := e.do(m, path(tenantA, ""), alice, nil)
		if r.status != 405 || r.header.Get("Allow") != "GET" {
			t.Errorf("%s: %d Allow=%q", m, r.status, r.header.Get("Allow"))
		}
	}
	for _, p := range []string{"/v1/tenants/" + tenantA + "/audit/extra", "/v1/tenants/" + tenantA + "/auditing", "/audit", "/"} {
		if r := e.get(p, alice); r.status != 404 {
			t.Errorf("%s: %d", p, r.status)
		}
	}
}

func TestPaginationWalksEveryEventOnceAndStops(t *testing.T) {
	e := newEnv(t)
	e.world()
	var want []string // newest first
	for i := 0; i < 5; i++ {
		want = append(want, e.seed(tenantA, alice, audit.Operation(access.ActionMembershipAdd), t0.Add(-time.Duration(i+1)*time.Hour)))
	}
	// Same timestamp: the id breaks the tie, a boundary inside it loses nothing.
	tie := t0.Add(-9 * time.Hour)
	x, y := e.seed(tenantA, alice, audit.Operation(access.ActionMembershipAdd), tie), e.seed(tenantA, alice, audit.Operation(access.ActionMembershipAdd), tie)
	want = append(want, y, x)

	var got []string
	query, pages, size := "limit=2&operation=membership.add", 0, 2
	for {
		l := e.list(e.get(path(tenantA, query), bob))
		got = append(got, ids(l)...)
		pages++
		if l.RetentionDays != defaultRetDy {
			t.Fatalf("retention_days = %d", l.RetentionDays)
		}
		if l.NextCursor == "" {
			break
		}
		if len(l.Events) != size {
			t.Fatalf("a page with a successor holds %d events, want %d", len(l.Events), size)
		}
		size = 3
		query = "limit=3&operation=membership.add&cursor=" + l.NextCursor // the page size may change
		if pages > 10 {
			t.Fatal("pagination does not end")
		}
	}
	// 7 events: 2, then 3, 3? limit changes after page 1: 2 + 3 + 2.
	if !equal(got, want) {
		t.Fatalf("walk = %v\nwant %v", got, want)
	}
	if pages != 3 {
		t.Fatalf("pages = %d, want 3", pages)
	}
}

func TestACursorIsBoundToItsTenantAccountAndFilters(t *testing.T) {
	e := newEnv(t)
	e.world()
	for i := 0; i < 4; i++ {
		e.seed(tenantA, alice, audit.Operation(access.ActionMembershipAdd), t0.Add(-time.Duration(i+1)*time.Hour))
		e.seed(tenantB, erin, audit.Operation(access.ActionMembershipAdd), t0.Add(-time.Duration(i+1)*time.Hour))
	}
	cur := e.list(e.get(path(tenantA, "limit=1&operation=membership.add"), bob)).NextCursor
	if cur == "" {
		t.Fatal("no cursor")
	}
	ok := func(step, p, as string) {
		t.Helper()
		e.list(e.get(p, as))
	}
	refused := func(step, p, as string, status int, code string) {
		t.Helper()
		r := e.get(p, as)
		if r.status != status || e.problem(r).Code != code {
			t.Fatalf("%s: %d %s, want %d %s", step, r.status, r.body, status, code)
		}
		if strings.Contains(string(r.body), `"events"`) {
			t.Fatalf("%s: data in a refusal", step)
		}
	}
	ok("same tenant, account and filters", path(tenantA, "limit=5&operation=membership.add&cursor="+cur), bob)
	refused("another tenant", path(tenantB, "operation=membership.add&cursor="+cur), bob, 400, "invalid_cursor")
	refused("another account", path(tenantA, "operation=membership.add&cursor="+cur), frank, 400, "invalid_cursor")
	refused("other filters", path(tenantA, "operation=membership.remove&cursor="+cur), bob, 400, "invalid_cursor")
	refused("no filter", path(tenantA, "cursor="+cur), bob, 400, "invalid_cursor")
	refused("added filter", path(tenantA, "operation=membership.add&outcome=allow&cursor="+cur), bob, 400, "invalid_cursor")
	replacement := "A"
	if cur[len(cur)-2] == 'A' {
		replacement = "B"
	}
	refused("tampered", path(tenantA, "operation=membership.add&cursor="+cur[:len(cur)-2]+replacement+cur[len(cur)-1:]), bob, 400, "invalid_cursor")
	refused("truncated", path(tenantA, "operation=membership.add&cursor="+cur[:len(cur)-5]), bob, 400, "invalid_cursor")
	refused("empty", path(tenantA, "cursor="), bob, 400, "invalid_cursor")
	refused("too long", path(tenantA, "cursor="+strings.Repeat("a", 300)), bob, 400, "invalid_cursor")
	refused("unsigned store cursor", path(tenantA, "cursor=1780000000000000.00000000-0000-4000-8000-000000000001"), bob, 400, "invalid_cursor")
	inner := strings.TrimPrefix(cur, "v1.")
	refused("signature removed", path(tenantA, "operation=membership.add&cursor=v1."+inner[:strings.LastIndex(inner, ".")]), bob, 400, "invalid_cursor")

	// A refused account learns nothing from a cursor: it gets the traced 403.
	n := len(e.journal(tenantA))
	refused("member replaying a cursor", path(tenantA, "operation=membership.add&cursor="+cur), carol, 403, "forbidden")
	if len(e.journal(tenantA)) != n+1 {
		t.Fatal("the refusal was not traced")
	}
}

func TestRetentionIsExplicitAndHidesExpiredEvents(t *testing.T) {
	e := newEnv(t) // 90 days
	e.world()
	old := e.seed(tenantA, alice, audit.Operation(access.ActionMembershipAdd), t0.Add(-100*24*time.Hour))
	edge := e.seed(tenantA, alice, audit.Operation(access.ActionMembershipAdd), t0.Add(-89*24*time.Hour))
	recent := e.seed(tenantA, alice, audit.Operation(access.ActionMembershipAdd), t0.Add(-time.Hour))

	l := e.list(e.get(path(tenantA, "operation=membership.add"), bob))
	if l.RetentionDays != 90 || !equal(ids(l), []string{recent, edge}) {
		t.Fatalf("retention %d, events %v (old=%s)", l.RetentionDays, ids(l), old)
	}
	// Asking for the expired period does not reach it.
	l = e.list(e.get(path(tenantA, "operation=membership.add&since="+t0.Add(-200*24*time.Hour).Format(time.RFC3339)), bob))
	for _, id := range ids(l) {
		if id == old {
			t.Fatal("an event past the retention was returned")
		}
	}
	// It is still stored: the purge, not the route, removes it.
	var n int
	if err := e.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE id = $1`, old).Scan(&n); err != nil || n != 1 {
		t.Fatalf("stored = %d, %v", n, err)
	}

	e2 := newEnv(t, func(o *options) { o.retention = 365 })
	e2.world()
	if l := e2.list(e2.get(path(tenantA, ""), bob)); l.RetentionDays != 365 {
		t.Fatalf("retention_days = %d", l.RetentionDays)
	}
}

func TestQueryParametersAreStrict(t *testing.T) {
	e := newEnv(t)
	e.world()
	bad := []string{
		"foo=1", "tenant_id=" + tenantB, "limit=0", "limit=501", "limit=-1", "limit=abc", "limit=01", "limit=1&limit=2", "limit=",
		"since=yesterday", "since=2026-06-01", "until=x", "since=2026-06-02T00:00:00Z&until=2026-06-01T00:00:00Z",
		"since=2026-06-01T00:00:00Z&until=2026-06-01T00:00:00Z",
		"actor=" + strings.ToUpper(bob), "actor=not-a-uuid", "operation=drop", "operation=", "outcome=maybe", "outcome=ALLOW",
		"%zz=1", "a=1;b=2", "operation=audit.read&operation=audit.read",
	}
	total := e.refusals("")
	for _, q := range bad {
		r := e.get(path(tenantA, q), bob)
		if r.status != 400 || e.problem(r).Code != "invalid_query" {
			t.Errorf("%q: %d %s", q, r.status, r.body)
		}
		// The same query by a refused account is a traced 403: no oracle.
		if r := e.get(path(tenantA, q), carol); r.status != 403 {
			t.Errorf("%q as a member: %d", q, r.status)
		}
	}
	// Only the refusals are traced, written or counted: one per request.
	if got, want := e.refusals(""), total+len(bad); got != want {
		t.Errorf("refusals = %d, want %d: a refused read must be traced and an invalid query must not be", got, want)
	}
	for _, q := range []string{"limit=1", "limit=500", "since=2026-05-30T12:00:00%2B02:00", "until=2026-07-01T00:00:00.123456Z", "operation=audit.read", "outcome=deny", "actor=" + alice} {
		if r := e.get(path(tenantA, q), bob); r.status != 200 {
			t.Errorf("%q: %d %s", q, r.status, r.body)
		}
	}
}

func TestFilters(t *testing.T) {
	e := newEnv(t)
	e.world()
	add := audit.Operation(access.ActionMembershipAdd)
	rm := audit.Operation(access.ActionMembershipRemove)
	h3 := e.seed(tenantA, alice, add, t0.Add(-3*time.Hour))
	h2 := e.seed(tenantA, bob, add, t0.Add(-2*time.Hour))
	h1 := e.seed(tenantA, alice, rm, t0.Add(-1*time.Hour))
	e.get(path(tenantA, ""), carol) // one traced refusal by carol

	for _, c := range []struct {
		q    string
		want []string
	}{
		{"operation=membership.add", []string{h2, h3}},
		{"operation=membership.remove", []string{h1}},
		{"operation=membership.add&actor=" + alice, []string{h3}},
		{"operation=membership.add&since=" + t0.Add(-2*time.Hour).Format(time.RFC3339), []string{h2}},
		{"operation=membership.add&until=" + t0.Add(-2*time.Hour).Format(time.RFC3339), []string{h3}},
		{"operation=membership.add&since=" + t0.Add(-3*time.Hour).Format(time.RFC3339) + "&until=" + t0.Add(-1*time.Hour).Format(time.RFC3339), []string{h2, h3}},
		{"outcome=deny&operation=membership.add", nil},
	} {
		if got := ids(e.list(e.get(path(tenantA, c.q), bob))); !equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.q, got, c.want)
		}
	}
	l := e.list(e.get(path(tenantA, "outcome=deny"), bob))
	if len(l.Events) != 1 || l.Events[0].ActorID != carol || l.Events[0].Reason != "role_not_permitted" ||
		l.Events[0].Operation != "audit.read" || l.Events[0].Resource.Type != "audit_log" || l.Events[0].Resource.ID != tenantA {
		t.Fatalf("deny events = %+v", l.Events)
	}
}

func TestARoleChangeIsReadableWithItsRolesAndNoSensitiveContent(t *testing.T) {
	e := newEnv(t)
	e.world()
	e.seedRoleChange(tenantA, alice, carol, access.RoleMember, access.RoleAdmin, t0.Add(-time.Hour))
	l := e.list(e.get(path(tenantA, "operation=membership.change_role"), bob))
	if len(l.Events) != 1 {
		t.Fatalf("events = %+v", l.Events)
	}
	ev := l.Events[0]
	if ev.PreviousRole != "member" || ev.NewRole != "admin" || ev.Resource.Type != "membership" || ev.Resource.ID != carol || ev.ActorID != alice {
		t.Fatalf("event = %+v", ev)
	}
}

func TestDependencyFailuresAreRefusalsNeverData(t *testing.T) {
	deny := func(t *testing.T, e *env, status int) response {
		t.Helper()
		r := e.get(path(tenantA, ""), bob)
		if r.status != status {
			t.Fatalf("status = %d, want %d: %s", r.status, status, r.body)
		}
		if strings.Contains(string(r.body), `"events"`) {
			t.Fatal("data returned although a dependency failed")
		}
		return r
	}
	t.Run("the trace cannot be written", func(t *testing.T) {
		e := newEnv(t)
		e.world()
		e.seed(tenantA, alice, audit.Operation(access.ActionMembershipAdd), t0.Add(-time.Hour))
		mustExec(t, e.admin, `REVOKE INSERT ON audit_events FROM `+e.dbRole)
		if p := e.problem(deny(t, e, 503)); p.Code != "unavailable" {
			t.Fatalf("problem = %+v", p)
		}
		// A refusal stays a refusal when it cannot be traced.
		if r := e.get(path(tenantA, ""), carol); r.status != 403 {
			t.Fatalf("status = %d", r.status)
		}
	})
	t.Run("memberships cannot be read", func(t *testing.T) {
		e := newEnv(t)
		e.world()
		mustExec(t, e.admin, `REVOKE SELECT ON memberships FROM `+e.dbRole)
		deny(t, e, 503)
		j := e.journal(tenantA)
		if last := j[len(j)-1]; last.Outcome != "deny" || last.Reason != "authorizer_unavailable" || last.Actor != bob {
			t.Fatalf("trace = %+v", last)
		}
	})
	t.Run("the tenant cannot be read", func(t *testing.T) {
		e := newEnv(t)
		e.world()
		mustExec(t, e.admin, `REVOKE SELECT ON tenants FROM `+e.dbRole)
		deny(t, e, 503)
	})
	t.Run("accounts cannot be read", func(t *testing.T) {
		e := newEnv(t)
		e.world()
		mustExec(t, e.admin, `REVOKE SELECT ON external_references FROM `+e.dbRole)
		deny(t, e, 503)
	})
	t.Run("the journal cannot be read", func(t *testing.T) {
		e := newEnv(t)
		e.world()
		mustExec(t, e.admin, `REVOKE SELECT ON audit_events FROM `+e.dbRole)
		deny(t, e, 503)
	})
	t.Run("the tenant kind is unknown", func(t *testing.T) {
		e := newEnv(t)
		e.world()
		mustExec(t, e.admin, `ALTER TABLE tenants DROP CONSTRAINT tenants_kind_check, DROP CONSTRAINT tenants_personal_owner_check, DROP CONSTRAINT tenants_name_kind_check`)
		mustExec(t, e.admin, `ALTER TABLE tenants DISABLE TRIGGER tenants_immutable_fields`)
		mustExec(t, e.admin, `UPDATE tenants SET kind = 'shared' WHERE id = $1`, tenantA)
		deny(t, e, 503) // not a group: never treated as one by default
	})
	t.Run("the database is gone", func(t *testing.T) {
		e := newEnv(t)
		e.world()
		e.app.Close()
		deny(t, e, 503)
	})
	t.Run("the schema lacks the group lifecycle", func(t *testing.T) {
		e := newEnv(t)
		e.world()
		mustExec(t, e.admin, `ALTER TABLE tenants DROP COLUMN archived_at CASCADE`)
		deny(t, e, 503) // an unreadable archive state is never "active"
	})
}

func TestTheRestrictedRoleCannotAlterOrPurgeTheJournal(t *testing.T) {
	e := newEnv(t)
	e.world()
	id := e.seed(tenantA, alice, audit.Operation(access.ActionMembershipAdd), t0.Add(-time.Hour))
	for _, q := range []string{
		`UPDATE audit_events SET outcome = 'deny'`,
		`DELETE FROM audit_events`,
		`TRUNCATE audit_events`,
		`SELECT audit_purge_before(now())`,
		`UPDATE memberships SET role = 'owner'`,
		`INSERT INTO users DEFAULT VALUES`,
	} {
		if _, err := e.app.Exec(q); err == nil {
			t.Errorf("the handler's role may run %q", q)
		}
	}
	// What it does need still works, and the event is untouched.
	if l := e.list(e.get(path(tenantA, "operation=membership.add"), bob)); !equal(ids(l), []string{id}) {
		t.Fatalf("events = %v", ids(l))
	}
}

func TestConcurrentReadsAndRefusals(t *testing.T) {
	e := newEnv(t)
	e.world()
	e.seed(tenantA, alice, audit.Operation(access.ActionMembershipAdd), t0.Add(-time.Hour))
	const n = 24
	var wg sync.WaitGroup
	statuses := make([]int, 2*n)
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); statuses[2*i] = e.get(path(tenantA, "limit=5"), bob).status }()
		go func() { defer wg.Done(); statuses[2*i+1] = e.get(path(tenantA, "limit=5"), carol).status }()
	}
	wg.Wait()
	for i, s := range statuses {
		if want := []int{200, 403}[i%2]; s != want {
			t.Fatalf("request %d: %d, want %d", i, s, want)
		}
	}
	// Every authorized read keeps its own trace. The refusals of the one
	// account are one event and a count, whatever the interleaving.
	allow, deny := 0, 0
	for _, s := range e.journal(tenantA) {
		if s.Op == "audit.read" && s.Outcome == "allow" {
			allow++
		}
		if s.Op == "audit.read" && s.Outcome == "deny" {
			deny++
		}
	}
	if allow != n || deny != 1 {
		t.Fatalf("traces: %d allowed, %d refusal events, want %d and 1", allow, deny, n)
	}
	if got := e.refusals(tenantA); got != n {
		t.Fatalf("refusals written or counted = %d, want %d", got, n)
	}
}

func ExampleConfig() {
	fmt.Println(httpaudit.Patterns())
	// Output: [/v1/tenants/{tenant_id}/audit]
}
