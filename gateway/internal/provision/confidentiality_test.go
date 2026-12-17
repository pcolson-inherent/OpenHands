package provision_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision/provisiontest"
)

var secrets = []string{"sub-alice", "alice@example.test", "Alice", "/team-a", "/team-b", "keycloak.example.test"}

func assertNoSecret(t *testing.T, what, text string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Errorf("%s leaks %q: %s", what, s, text)
		}
	}
}

func TestIdentityDoesNotPrintItsData(t *testing.T) {
	id := alice()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		assertNoSecret(t, "fmt "+verb, fmt.Sprintf(verb, id))
		assertNoSecret(t, "fmt "+verb+" in a slice", fmt.Sprintf(verb, []provision.Identity{id}))
	}

	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("login", "identity", id)
	assertNoSecret(t, "slog", buf.String())
}

func TestResultDoesNotPrintGroups(t *testing.T) {
	res := mustProvision(t, newProvisioner(t, provisiontest.NewMemory(), provision.PolicyBoth), alice())
	assertNoSecret(t, "Result", fmt.Sprintf("%v %+v %s", res, res, res))
}

type leakyStore struct{ provision.Store }

func (leakyStore) InTx(context.Context, func(provision.Tx) error) error {
	return errors.New(`pq: duplicate key (issuer, subject)=(https://keycloak.example.test/realms/canvas, sub-alice) email alice@example.test dsn=postgres://gw:hunter2@db`)
}

func TestErrorsNeverCarryIdentityDataOrStoreText(t *testing.T) {
	_, err := newProvisioner(t, leakyStore{}, provision.PolicyBoth).Provision(context.Background(), alice())
	if !errors.Is(err, provision.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
	assertNoSecret(t, "store failure error", err.Error())
	if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "postgres") {
		t.Errorf("store text leaked: %s", err)
	}
	if errors.Unwrap(err) == nil {
		t.Error("the cause must stay reachable for the operator through Unwrap")
	}

	bad := alice()
	bad.Subject = ""
	_, err = newProvisioner(t, provisiontest.NewMemory(), provision.PolicyBoth).Provision(context.Background(), bad)
	assertNoSecret(t, "invalid identity error", err.Error())

	_, err = provision.ParsePolicy("sub-alice")
	assertNoSecret(t, "policy error", err.Error())
}
