package spaces_test

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/spaces"
)

// The three policies, against the real schema (0001 and 0002).

var allPolicies = []provision.Policy{provision.PolicyPersonal, provision.PolicyGroups, provision.PolicyBoth}

// expectedFor keeps what a policy exposes: personal spaces, groups, or both,
// in the order of the contract (personal first).
func expectedFor(policy provision.Policy, personal []space, groups []space) []space {
	out := []space{}
	if policy != provision.PolicyGroups {
		out = append(out, personal...)
	}
	if policy != provision.PolicyPersonal {
		out = append(out, groups...)
	}
	return out
}

func TestEveryPolicyExposesOnlyItsKindsWithTheRoleOfTheAccount(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, testIssuer, "alice")
	bob := e.user(t, testIssuer, "bob")
	carol := e.user(t, testIssuer, "carol")

	alicePersonal := e.personal(t, alice, "")
	bobPersonal := e.personal(t, bob, "")
	carolPersonal := e.personal(t, carol, "")

	// One group per role of alice, all owned by bob except her own.
	owned := e.group(t, alice, "A propriétaire")
	asAdmin := e.group(t, bob, "B admin")
	e.join(t, asAdmin, alice, "admin")
	asMember := e.group(t, bob, "C membre")
	e.join(t, asMember, alice, "member")
	asReader := e.group(t, bob, "D lecteur")
	e.join(t, asReader, alice, "reader")
	// Groups alice must never see: not hers, and archived ones (hers or not).
	bobOnly := e.group(t, bob, "Z privé de Bob")
	carolOnly := e.group(t, carol, "Y privé de Carol")
	archivedOwn := e.group(t, alice, "X archivé à Alice")
	archivedShared := e.group(t, bob, "W archivé partagé")
	e.join(t, archivedShared, alice, "reader")
	e.archive(t, archivedOwn)
	e.archive(t, archivedShared)

	aliceGroups := []space{
		{ID: owned, Kind: "group", Name: str("A propriétaire"), Role: "owner"},
		{ID: asAdmin, Kind: "group", Name: str("B admin"), Role: "admin"},
		{ID: asMember, Kind: "group", Name: str("C membre"), Role: "member"},
		{ID: asReader, Kind: "group", Name: str("D lecteur"), Role: "reader"},
	}
	// bob owns the shared archived group too, but it is archived: not listed.
	bobGroups := []space{
		{ID: asAdmin, Kind: "group", Name: str("B admin"), Role: "owner"},
		{ID: asMember, Kind: "group", Name: str("C membre"), Role: "owner"},
		{ID: asReader, Kind: "group", Name: str("D lecteur"), Role: "owner"},
		{ID: bobOnly, Kind: "group", Name: str("Z privé de Bob"), Role: "owner"},
	}
	carolGroups := []space{{ID: carolOnly, Kind: "group", Name: str("Y privé de Carol"), Role: "owner"}}

	for _, policy := range allPolicies {
		for _, tc := range []struct {
			subject  string
			personal []space
			groups   []space
		}{
			{"alice", []space{{ID: alicePersonal, Kind: "personal", Role: "owner"}}, aliceGroups},
			{"bob", []space{{ID: bobPersonal, Kind: "personal", Role: "owner"}}, bobGroups},
			{"carol", []space{{ID: carolPersonal, Kind: "personal", Role: "owner"}}, carolGroups},
		} {
			rec := do(newHandler(t, e.app, policy, asAccount(tc.subject)), http.MethodGet, spaces.Pattern)
			got, want := decode(t, rec), expectedFor(policy, tc.personal, tc.groups)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("policy %s, %s:\n got %+v\nwant %+v", policy, tc.subject, got, want)
			}
			for _, hidden := range []string{archivedOwn, archivedShared, "archivé"} {
				if tc.subject == "alice" && strings.Contains(rec.Body.String(), hidden) {
					t.Errorf("policy %s: archived group leaked (%q): %s", policy, hidden, rec.Body)
				}
			}
		}
	}
}

func TestArchivingAndRestoringFollowsThePolicyOnTheNextRequest(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, testIssuer, "alice")
	reader := e.user(t, testIssuer, "reader")
	personal := e.personal(t, alice, "")
	group := e.group(t, alice, "Projet")
	e.join(t, group, reader, "reader")
	e.personal(t, reader, "")

	for _, policy := range allPolicies {
		h := newHandler(t, e.app, policy, asAccount("alice"))
		hr := newHandler(t, e.app, policy, asAccount("reader"))
		for _, step := range []struct {
			archived     bool
			wantAlice    []string
			wantReaderGp bool
		}{
			{false, expectedIDs(policy, []string{personal}, []string{group}), policy != provision.PolicyPersonal},
			{true, expectedIDs(policy, []string{personal}, nil), false},
			{false, expectedIDs(policy, []string{personal}, []string{group}), policy != provision.PolicyPersonal},
		} {
			if step.archived {
				e.archive(t, group)
			} else {
				e.unarchive(t, group)
			}
			if got := ids(list(t, h)); !reflect.DeepEqual(got, step.wantAlice) {
				t.Errorf("policy %s, archived=%v: alice %v, want %v", policy, step.archived, got, step.wantAlice)
			}
			seesGroup := false
			for _, s := range list(t, hr) {
				seesGroup = seesGroup || s.ID == group
			}
			if seesGroup != step.wantReaderGp {
				t.Errorf("policy %s, archived=%v: reader sees the group = %v, want %v", policy, step.archived, seesGroup, step.wantReaderGp)
			}
		}
	}
}

func expectedIDs(policy provision.Policy, personal, groups []string) []string {
	out := []string{}
	if policy != provision.PolicyGroups {
		out = append(out, personal...)
	}
	if policy != provision.PolicyPersonal {
		out = append(out, groups...)
	}
	return out
}

func TestJSONContractForEveryPolicy(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, testIssuer, "alice")
	personal := e.personal(t, alice, "")
	group := e.group(t, alice, "Équipe")

	personalEntry := `{"id":"` + personal + `","kind":"personal","name":null,"role":"owner"}`
	groupEntry := `{"id":"` + group + `","kind":"group","name":"Équipe","role":"owner"}`
	for policy, entries := range map[provision.Policy]string{
		provision.PolicyPersonal: personalEntry,
		provision.PolicyGroups:   groupEntry,
		provision.PolicyBoth:     personalEntry + "," + groupEntry,
	} {
		rec := do(newHandler(t, e.app, policy, asAccount("alice")), http.MethodGet, spaces.Pattern)
		if want := `{"tenants":[` + entries + "]}\n"; rec.Body.String() != want {
			t.Errorf("policy %s: body = %q, want %q", policy, rec.Body, want)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("policy %s: Content-Type = %q", policy, ct)
		}
	}
}

// What the personal policy may rely on. A deployment that only exposes
// personal spaces is allowed to stop at migration 0001: the gateway checks at
// startup that tenants has name and archived_at only when the policy is groups
// or both. So the personal statement must not read either column.

func TestPersonalPolicyWorksOnADatabaseThatStopsAt0001(t *testing.T) {
	e := newEnvWith(t, migration0001)
	alice := e.user(t, testIssuer, "alice")
	bob := e.user(t, testIssuer, "bob")
	alicePersonal := e.personal(t, alice, "")
	bobPersonal := e.personal(t, bob, "")
	e.bareGroup(t, alice) // a group exists, without name or archive columns

	rec := do(newHandler(t, e.app, provision.PolicyPersonal, asAccount("alice")), http.MethodGet, spaces.Pattern)
	want := `{"tenants":[{"id":"` + alicePersonal + `","kind":"personal","name":null,"role":"owner"}]}` + "\n"
	if rec.Body.String() != want {
		t.Errorf("alice: %d %q, want %q", rec.Code, rec.Body, want)
	}
	if got := ids(list(t, newHandler(t, e.app, provision.PolicyPersonal, asAccount("bob")))); !reflect.DeepEqual(got, []string{bobPersonal}) {
		t.Errorf("bob: %v, want his personal space only", got)
	}
	if got := list(t, newHandler(t, e.app, provision.PolicyPersonal, asAccount("ghost"))); len(got) != 0 {
		t.Errorf("unknown account: %+v", got)
	}
}

func TestGroupPoliciesRefuseADatabaseThatStopsAt0001(t *testing.T) {
	// The startup check makes this unreachable in production. If it ever
	// happened, the answer is a 503: no fallback to a list without names.
	e := newEnvWith(t, migration0001)
	alice := e.user(t, testIssuer, "alice")
	e.personal(t, alice, "")
	e.bareGroup(t, alice)

	for _, policy := range []provision.Policy{provision.PolicyGroups, provision.PolicyBoth} {
		wantProblem(t, do(newHandler(t, e.app, policy, asAccount("alice")), http.MethodGet, spaces.Pattern),
			http.StatusServiceUnavailable, "unavailable")
	}
}

func TestPersonalPolicyNeverReadsNameOrArchivedAt(t *testing.T) {
	// 0002 is applied and holds data, but the role cannot read the columns it
	// added: only a statement that never mentions them still answers.
	e := newEnv(t)
	alice := e.user(t, testIssuer, "alice")
	personal := e.personal(t, alice, "")
	group := e.group(t, alice, "Secret")
	e.archive(t, group)
	e.exec(t, `REVOKE SELECT ON tenants FROM gw_app`)
	e.exec(t, `GRANT SELECT (id, kind, personal_owner_user_id) ON tenants TO gw_app`)

	rec := do(newHandler(t, e.app, provision.PolicyPersonal, asAccount("alice")), http.MethodGet, spaces.Pattern)
	want := `{"tenants":[{"id":"` + personal + `","kind":"personal","name":null,"role":"owner"}]}` + "\n"
	if rec.Body.String() != want {
		t.Errorf("personal: %d %q, want %q", rec.Code, rec.Body, want)
	}
	for _, policy := range []provision.Policy{provision.PolicyGroups, provision.PolicyBoth} {
		wantProblem(t, do(newHandler(t, e.app, policy, asAccount("alice")), http.MethodGet, spaces.Pattern),
			http.StatusServiceUnavailable, "unavailable")
	}
}

// The personal statement does not filter on archived_at because 0002 makes an
// archived or named personal tenant impossible. This pins that guarantee.
func TestMigration0002KeepsPersonalTenantsUnarchivedAndUnnamed(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, testIssuer, "alice")
	personal := e.personal(t, alice, "")

	for name, stmt := range map[string]string{
		"archive": `UPDATE tenants SET archived_at = now() WHERE id = $1::uuid`,
		"name":    `UPDATE tenants SET name = 'Mon espace' WHERE id = $1::uuid`,
	} {
		_, err := e.admin.Exec(stmt, personal)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Errorf("%s a personal tenant: err = %v, want a check violation (23514)", name, err)
		}
	}
}
