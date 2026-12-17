package provision_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision/provisiontest"
)

// recorder is the downstream SessionCreator (#6): it records what it was given.
type recorder struct {
	calls   int
	result  provision.Result
	hasRes  bool
	failure error
}

func (r *recorder) CreateSession(ctx context.Context, w http.ResponseWriter, _ *http.Request, _ oidc.Login) error {
	r.calls++
	r.result, r.hasRes = provision.ResultFromContext(ctx)
	if r.failure != nil {
		return r.failure
	}
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "opaque"})
	return nil
}

func oidcLogin(subject, email string, groups ...string) oidc.Login {
	return oidc.Login{Identity: oidc.Identity{
		Issuer: issuer, Subject: subject, Email: email, EmailVerified: true, Name: "Alice", Groups: groups,
	}}
}

func newSessions(t *testing.T, s provision.Store, policy provision.Policy, next oidc.SessionCreator) oidc.SessionCreator {
	t.Helper()
	sc, err := provision.NewSessionCreator(newProvisioner(t, s, policy), next)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func login(sc oidc.SessionCreator, l oidc.Login) (*httptest.ResponseRecorder, error) {
	w := httptest.NewRecorder()
	return w, sc.CreateSession(context.Background(), w, httptest.NewRequest(http.MethodGet, "/callback", nil), l)
}

func TestSessionIsCreatedOnlyAfterProvisioning(t *testing.T) {
	m := provisiontest.NewMemory()
	next := &recorder{}
	w, err := login(newSessions(t, m, provision.PolicyBoth, next), oidcLogin("sub-alice", "alice@example.test", "/team-b", "/team-a"))
	if err != nil {
		t.Fatal(err)
	}

	if next.calls != 1 || !next.hasRes || next.result.AccountID == "" || !next.result.HasPersonalTenant() {
		t.Fatalf("downstream got %d call(s), result %v (present %v); want one call with an account and a personal tenant", next.calls, next.result, next.hasRes)
	}
	if want := []string{"/team-a", "/team-b"}; !reflect.DeepEqual(next.result.Groups, want) {
		t.Errorf("groups = %v, want %v", next.result.Groups, want)
	}
	if len(w.Result().Cookies()) != 1 {
		t.Error("the downstream session cookie was not set")
	}
	if a, p := m.Counts(); a != 1 || p != 1 {
		t.Errorf("accounts/personal tenants = %d/%d, want 1/1", a, p)
	}
}

func TestChangingEmailAtTheProviderKeepsTheSameSpace(t *testing.T) {
	m := provisiontest.NewMemory()
	next := &recorder{}
	sc := newSessions(t, m, provision.PolicyPersonal, next)

	if _, err := login(sc, oidcLogin("sub-alice", "alice@example.test")); err != nil {
		t.Fatal(err)
	}
	before := next.result
	if _, err := login(sc, oidcLogin("sub-alice", "alice.new@example.test")); err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(next.result, before) {
		t.Errorf("after the email change %v, want %v", next.result, before)
	}
	if a, p := m.Counts(); a != 1 || p != 1 {
		t.Errorf("accounts/personal tenants = %d/%d, want 1/1", a, p)
	}
}

func TestGroupsOnlyLoginHasNoPersonalSpace(t *testing.T) {
	m := provisiontest.NewMemory()
	next := &recorder{}
	if _, err := login(newSessions(t, m, provision.PolicyGroups, next), oidcLogin("sub-alice", "", "/team-a")); err != nil {
		t.Fatal(err)
	}
	if next.result.HasPersonalTenant() {
		t.Errorf("groups policy gave the personal tenant %s", next.result.PersonalTenant)
	}
	if a, p := m.Counts(); a != 1 || p != 0 {
		t.Errorf("accounts/personal tenants = %d/%d, want 1/0", a, p)
	}
}

func TestNoSessionIsCreatedWhenProvisioningFails(t *testing.T) {
	cases := map[string]struct {
		store provision.Store
		login oidc.Login
		want  error
	}{
		"store down":       {leakyStore{}, oidcLogin("sub-alice", ""), provision.ErrUnavailable},
		"unusable subject": {provisiontest.NewMemory(), oidcLogin("", ""), provision.ErrInvalidIdentity},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			next := &recorder{}
			w, err := login(newSessions(t, c.store, provision.PolicyPersonal, next), c.login)

			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			assertNoSecret(t, "session error", err.Error())
			if next.calls != 0 {
				t.Error("a session was created without a provisioned account")
			}
			if len(w.Header()) != 0 || w.Body.Len() != 0 {
				t.Errorf("the response was touched: headers %v", w.Header())
			}
		})
	}
}

func TestDownstreamFailureIsReturnedAndAccountStaysIdempotent(t *testing.T) {
	m := provisiontest.NewMemory()
	boom := errors.New("boom")
	failing := &recorder{failure: boom}
	if _, err := login(newSessions(t, m, provision.PolicyPersonal, failing), oidcLogin("sub-alice", "")); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the downstream error", err)
	}

	ok := &recorder{}
	if _, err := login(newSessions(t, m, provision.PolicyPersonal, ok), oidcLogin("sub-alice", "")); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ok.result, failing.result) {
		t.Errorf("retry after a failed session got %v, want the same space %v", ok.result, failing.result)
	}
}

func TestSessionCreatorRequiresItsParts(t *testing.T) {
	pr := newProvisioner(t, provisiontest.NewMemory(), provision.PolicyPersonal)
	if _, err := provision.NewSessionCreator(nil, &recorder{}); err == nil {
		t.Error("a nil provisioner was accepted")
	}
	if _, err := provision.NewSessionCreator(pr, nil); err == nil {
		t.Error("a nil downstream creator was accepted")
	}
}
