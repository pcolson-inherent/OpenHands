package spaces_test

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/spaces"
)

func newGroupSyncTestEnv(t *testing.T) env {
	t.Helper()
	e := newEnvWith(t, migration0001, migration0002, "0011_group_sync.up.sql")
	e.exec(t, `GRANT SELECT ON effective_memberships, synced_memberships TO gw_app`)
	return e
}

func newGroupSyncHandler(t *testing.T, db env, policy provision.Policy, sync bool, auth httpapi.Authenticator) http.Handler {
	t.Helper()
	h, err := spaces.New(spaces.Config{Authenticator: auth, DB: db.app, Policy: policy, GroupSync: sync})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestGroupSyncListsEffectiveMembershipsOnlyWhenEnabled(t *testing.T) {
	e := newGroupSyncTestEnv(t)
	alice := e.user(t, testIssuer, "alice")
	bob := e.user(t, testIssuer, "bob")
	carol := e.user(t, testIssuer, "carol")
	alicePersonal := e.personal(t, alice, "")
	bobPersonal := e.personal(t, bob, "")
	carolPersonal := e.personal(t, carol, "")
	group := e.group(t, alice, "Sync group")

	e.join(t, group, bob, "reader")
	e.exec(t, `INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
		VALUES ($1::uuid, $2::uuid, 'admin', now() + interval '1 hour')`, group, bob)
	e.exec(t, `INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
		VALUES ($1::uuid, $2::uuid, 'member', now() + interval '1 hour')`, group, carol)

	// With GroupSync, the strongest active manual or synchronized role wins.
	bobView := list(t, newGroupSyncHandler(t, e, provision.PolicyBoth, true, asAccount("bob")))
	wantBob := []space{
		{ID: bobPersonal, Kind: "personal", Name: nil, Role: "owner"},
		{ID: group, Kind: "group", Name: str("Sync group"), Role: "admin"},
	}
	if !reflect.DeepEqual(bobView, wantBob) {
		t.Errorf("bob with GroupSync = %+v, want %+v", bobView, wantBob)
	}
	carolView := list(t, newGroupSyncHandler(t, e, provision.PolicyBoth, true, asAccount("carol")))
	wantCarol := []space{
		{ID: carolPersonal, Kind: "personal", Name: nil, Role: "owner"},
		{ID: group, Kind: "group", Name: str("Sync group"), Role: "member"},
	}
	if !reflect.DeepEqual(carolView, wantCarol) {
		t.Errorf("carol with GroupSync = %+v, want %+v", carolView, wantCarol)
	}

	// Without GroupSync, only the manual membership is read.
	bobManual := list(t, newGroupSyncHandler(t, e, provision.PolicyBoth, false, asAccount("bob")))
	wantManual := []space{
		{ID: bobPersonal, Kind: "personal", Name: nil, Role: "owner"},
		{ID: group, Kind: "group", Name: str("Sync group"), Role: "reader"},
	}
	if !reflect.DeepEqual(bobManual, wantManual) {
		t.Errorf("bob without GroupSync = %+v, want %+v", bobManual, wantManual)
	}
	carolManual := list(t, newGroupSyncHandler(t, e, provision.PolicyBoth, false, asAccount("carol")))
	if want := []space{{ID: carolPersonal, Kind: "personal", Name: nil, Role: "owner"}}; !reflect.DeepEqual(carolManual, want) {
		t.Errorf("carol without GroupSync = %+v, want %+v", carolManual, want)
	}

	// Personal policy keeps the manual statement even with GroupSync enabled.
	alicePersonalOnly := list(t, newGroupSyncHandler(t, e, provision.PolicyPersonal, true, asAccount("alice")))
	if want := []space{{ID: alicePersonal, Kind: "personal", Name: nil, Role: "owner"}}; !reflect.DeepEqual(alicePersonalOnly, want) {
		t.Errorf("alice personal policy with GroupSync = %+v, want %+v", alicePersonalOnly, want)
	}
}

func TestGroupSyncFollowsRemovalExpirationRoleChangeAndArchive(t *testing.T) {
	e := newGroupSyncTestEnv(t)
	alice := e.user(t, testIssuer, "alice")
	bob := e.user(t, testIssuer, "bob")
	carol := e.user(t, testIssuer, "carol")
	group := e.group(t, alice, "Sync lifecycle")

	e.join(t, group, bob, "reader")
	e.exec(t, `INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
		VALUES ($1::uuid, $2::uuid, 'admin', now() + interval '1 hour')`, group, bob)
	e.exec(t, `INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
		VALUES ($1::uuid, $2::uuid, 'admin', now() + interval '1 hour')`, group, carol)

	h := newGroupSyncHandler(t, e, provision.PolicyGroups, true, asAccount("bob"))
	roleOf := func(subject, id string) (string, bool) {
		t.Helper()
		rec := do(newGroupSyncHandler(t, e, provision.PolicyGroups, true, asAccount(subject)), http.MethodGet, spaces.Pattern)
		for _, s := range decode(t, rec) {
			if s.ID == id {
				return s.Role, true
			}
		}
		return "", false
	}

	if role, ok := roleOf("bob", group); !ok || role != "admin" {
		t.Fatalf("initial synced role = %q, %v; want admin", role, ok)
	}

	e.exec(t, `UPDATE synced_memberships SET role = 'member' WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, group, bob)
	if role, ok := roleOf("bob", group); !ok || role != "member" {
		t.Fatalf("changed synced role = %q, %v; want member", role, ok)
	}

	// Removing the synchronized row falls back to the distinct manual grant.
	e.exec(t, `DELETE FROM synced_memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, group, bob)
	if role, ok := roleOf("bob", group); !ok || role != "reader" {
		t.Fatalf("manual fallback after removal = %q, %v; want reader", role, ok)
	}

	// A synchronized-only account loses both the id and the group name.
	e.exec(t, `DELETE FROM synced_memberships WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, group, carol)
	rec := do(newGroupSyncHandler(t, e, provision.PolicyGroups, true, asAccount("carol")), http.MethodGet, spaces.Pattern)
	if got := decode(t, rec); len(got) != 0 {
		t.Fatalf("carol after synchronized removal = %+v, want empty", got)
	}
	if strings.Contains(rec.Body.String(), "Sync lifecycle") {
		t.Errorf("removed synchronized member leaked the group name: %s", rec.Body)
	}

	// Expiration behaves strictly: the manual role remains, a synchronized-only
	// account is refused, and no name is served.
	e.exec(t, `INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
		VALUES ($1::uuid, $2::uuid, 'admin', now() - interval '1 second')`, group, carol)
	e.exec(t, `INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
		VALUES ($1::uuid, $2::uuid, 'admin', now() - interval '1 second')`, group, bob)
	if role, ok := roleOf("bob", group); !ok || role != "reader" {
		t.Fatalf("manual fallback after expiration = %q, %v; want reader", role, ok)
	}
	rec = do(newGroupSyncHandler(t, e, provision.PolicyGroups, true, asAccount("carol")), http.MethodGet, spaces.Pattern)
	if got := decode(t, rec); len(got) != 0 {
		t.Fatalf("carol after expiration = %+v, want empty", got)
	}
	if strings.Contains(rec.Body.String(), "Sync lifecycle") {
		t.Errorf("expired synchronized grant leaked the group name: %s", rec.Body)
	}

	// Archiving hides the group even when synchronized rights are active.
	e.exec(t, `UPDATE synced_memberships SET expires_at = now() + interval '1 hour'
		WHERE tenant_id = $1::uuid AND user_id = $2::uuid`, group, bob)
	e.archive(t, group)
	rec = do(h, http.MethodGet, spaces.Pattern)
	if got := decode(t, rec); len(got) != 0 {
		t.Fatalf("archived group listed with GroupSync = %+v, want empty", got)
	}
	if strings.Contains(rec.Body.String(), "Sync lifecycle") {
		t.Errorf("archived synchronized group leaked its name: %s", rec.Body)
	}
	e.unarchive(t, group)
	if role, ok := roleOf("bob", group); !ok || role != "admin" {
		t.Fatalf("restored synchronized group = %q, %v; want admin", role, ok)
	}
}

func TestGroupSyncFailsClosedOnMalformedRolesAndMissingMigration(t *testing.T) {
	e := newGroupSyncTestEnv(t)
	alice := e.user(t, testIssuer, "alice")
	bob := e.user(t, testIssuer, "bob")
	carol := e.user(t, testIssuer, "carol")
	group := e.group(t, alice, "Malformed roles")
	e.join(t, group, bob, "reader")

	// Corrupt the schema constraints in the test database to feed roles the
	// real constraints refuse, and prove that only valid active roles count.
	e.exec(t, `ALTER TABLE synced_memberships DROP CONSTRAINT synced_memberships_role_check`)
	e.exec(t, `ALTER TABLE memberships DROP CONSTRAINT memberships_role_check`)
	e.exec(t, `INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
		VALUES ($1::uuid, $2::uuid, 'superuser', now() + interval '1 hour')`, group, bob)
	e.exec(t, `INSERT INTO synced_memberships (tenant_id, user_id, role, expires_at)
		VALUES ($1::uuid, $2::uuid, 'owner', now() + interval '1 hour')`, group, carol)
	e.join(t, group, carol, "root")

	for _, who := range []string{"bob", "carol"} {
		rec := do(newGroupSyncHandler(t, e, provision.PolicyGroups, true, asAccount(who)), http.MethodGet, spaces.Pattern)
		if who == "bob" {
			if got, want := decode(t, rec), []space{{ID: group, Kind: "group", Name: str("Malformed roles"), Role: "reader"}}; !reflect.DeepEqual(got, want) {
				t.Errorf("bob with malformed synchronized role = %+v, want valid manual fallback %+v", got, want)
			}
			continue
		}
		if got := decode(t, rec); len(got) != 0 {
			t.Errorf("carol with malformed roles = %+v, want empty", got)
		}
	}

	// A deployment that enables GroupSync without migration 0011 gets a 503,
	// never a silent fallback to manual memberships.
	manual := newEnv(t)
	manualUser := manual.user(t, testIssuer, "alice")
	manual.group(t, manualUser, "No view")
	rec := do(newGroupSyncHandler(t, manual, provision.PolicyGroups, true, asAccount("alice")), http.MethodGet, spaces.Pattern)
	wantProblem(t, rec, http.StatusServiceUnavailable, "unavailable")

	// The personal policy still runs on a database that stops at 0001 even when
	// GroupSync is enabled: synchronized grants never target personal spaces.
	old := newEnvWith(t, migration0001)
	oldUser := old.user(t, testIssuer, "alice")
	personal := old.personal(t, oldUser, "")
	rec = do(newGroupSyncHandler(t, old, provision.PolicyPersonal, true, asAccount("alice")), http.MethodGet, spaces.Pattern)
	if got, want := decode(t, rec), []space{{ID: personal, Kind: "personal", Name: nil, Role: "owner"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("personal policy on 0001 with GroupSync = %+v, want %+v", got, want)
	}
}
