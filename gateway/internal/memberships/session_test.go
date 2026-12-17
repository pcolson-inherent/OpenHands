package memberships

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
)

// sessions is the test double of the server-side session layer (#6): the
// identity it holds is the only thing the adapter may trust.
type sessions struct {
	id  httpapi.Identity
	err error
}

func (s sessions) Authenticate(*http.Request) (httpapi.Identity, error) { return s.id, s.err }

func TestSessionAuthenticatorResolvesTheAccountByIssuerAndSubject(t *testing.T) {
	db := testDB(t, 4)
	f := fixture{t: t, db: db}
	alice, _ := f.user()
	bob, _ := f.user()

	auth, err := NewSessionAuthenticator(db, sessions{id: identityOf(alice)})
	if err != nil {
		t.Fatal(err)
	}
	got, err := auth.Authenticate(httptest.NewRequest("GET", "/", nil))
	if err != nil || got != alice {
		t.Fatalf("got %v %v, want alice", got, err)
	}

	// Nothing the browser sends designates the actor.
	r := httptest.NewRequest("GET", "/", nil)
	for _, h := range []string{"X-User", "X-User-Id", "X-Forwarded-User", "X-Auth-Request-User", "X-Actor"} {
		r.Header.Set(h, bob.String())
	}
	r.URL.RawQuery = "user_id=" + bob.String() + "&actor=" + bob.String()
	if got, err := auth.Authenticate(r); err != nil || got != alice {
		t.Fatalf("request fields must be ignored: %v %v", got, err)
	}
}

func TestSessionAuthenticatorMatchesTheIdentityExactly(t *testing.T) {
	db := testDB(t, 4)
	f := fixture{t: t, db: db}
	alice, _ := f.user()
	// Same subject, another issuer: another account.
	other := newUUID()
	f.tx(
		[]any{`INSERT INTO users (id) VALUES ($1)`, other},
		[]any{`INSERT INTO external_references (user_id, issuer, subject) VALUES ($1, 'https://other.test', $2)`, other, identityOf(alice).Subject},
	)

	id := identityOf(alice)
	cases := map[string]httpapi.Identity{
		"other issuer, same subject": {Issuer: "https://other.test", Subject: id.Subject},
		"issuer with a trailing /":   {Issuer: id.Issuer + "/", Subject: id.Subject},
		"subject case variant":       {Issuer: id.Issuer, Subject: strings.ToUpper(id.Subject)},
		"subject with a space":       {Issuer: id.Issuer, Subject: id.Subject + " "},
		"email-like value":           {Issuer: id.Issuer, Subject: "alice@example.test"},
	}
	for name, ident := range cases {
		auth, err := NewSessionAuthenticator(db, sessions{id: ident})
		if err != nil {
			t.Fatal(err)
		}
		got, err := auth.Authenticate(httptest.NewRequest("GET", "/", nil))
		if name == "other issuer, same subject" {
			if err != nil || got.String() != other || got == alice {
				t.Fatalf("%s: want the other account, got %v %v", name, got, err)
			}
			continue
		}
		if !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("%s: an identity without an exact account is unauthenticated, got %v %v", name, got, err)
		}
	}
}

func TestSessionAuthenticatorFailureModes(t *testing.T) {
	db := testDB(t, 4)
	f := fixture{t: t, db: db}
	alice, _ := f.user()
	req := httptest.NewRequest("GET", "/", nil)

	t.Run("no session is unauthenticated", func(t *testing.T) {
		auth, _ := NewSessionAuthenticator(db, sessions{err: httpapi.ErrUnauthenticated})
		if _, err := auth.Authenticate(req); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a session layer that is unavailable is not unauthenticated", func(t *testing.T) {
		for _, cause := range []error{httpapi.ErrUnavailable, errors.New("store down"), httpapi.ErrForbidden} {
			auth, _ := NewSessionAuthenticator(db, sessions{err: cause})
			_, err := auth.Authenticate(req)
			if err == nil || errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("%v must fail closed as an error that is not a plain 401, got %v", cause, err)
			}
		}
	})
	t.Run("an empty identity is a fault, not an account", func(t *testing.T) {
		auth, _ := NewSessionAuthenticator(db, sessions{})
		if _, err := auth.Authenticate(req); err == nil || errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a database failure is unavailable and does not leak the identity", func(t *testing.T) {
		broken := testDB(t, 1)
		auth, _ := NewSessionAuthenticator(broken, sessions{id: identityOf(alice)})
		_ = broken.Close()
		_, err := auth.Authenticate(req)
		if err == nil || errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("got %v", err)
		}
		if strings.Contains(err.Error(), identityOf(alice).Subject) {
			t.Fatal("the error text must not carry the subject")
		}
	})
	t.Run("constructor refuses missing dependencies", func(t *testing.T) {
		if _, err := NewSessionAuthenticator(nil, sessions{}); err == nil {
			t.Fatal("nil database")
		}
		if _, err := NewSessionAuthenticator(db, nil); err == nil {
			t.Fatal("nil session authenticator")
		}
	})
}
