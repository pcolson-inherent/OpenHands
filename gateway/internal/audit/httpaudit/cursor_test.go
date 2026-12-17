package httpaudit

import (
	"strings"
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

func mustIDs(t *testing.T) (tenant.ID, tenant.ID, access.UserID, access.UserID) {
	t.Helper()
	a, err := tenant.Parse("3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := tenant.Parse("9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d")
	u, _ := access.ParseUserID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	v, _ := access.ParseUserID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
	return a, b, u, v
}

func TestCursorOpensOnlyForTheTenantAccountAndFiltersItWasSealedFor(t *testing.T) {
	ta, tb, u, v := mustIDs(t)
	c := cursorCodec{key: []byte("0123456789abcdef0123456789abcdef")}
	other := cursorCodec{key: []byte("fedcba9876543210fedcba9876543210")}
	const inner = "1780000000000000.00000000-0000-4000-8000-000000000001"
	sealed := c.seal(ta, u, "f1", inner)

	if got, ok := c.open(ta, u, "f1", sealed); !ok || got != inner {
		t.Fatalf("open = %q, %v", got, ok)
	}
	for name, try := range map[string]func() (string, bool){
		"another tenant":   func() (string, bool) { return c.open(tb, u, "f1", sealed) },
		"another account":  func() (string, bool) { return c.open(ta, v, "f1", sealed) },
		"other filters":    func() (string, bool) { return c.open(ta, u, "f2", sealed) },
		"another key":      func() (string, bool) { return other.open(ta, u, "f1", sealed) },
		"no signature":     func() (string, bool) { return c.open(ta, u, "f1", "v1."+inner) },
		"empty signature":  func() (string, bool) { return c.open(ta, u, "f1", "v1."+inner+".") },
		"bare store value": func() (string, bool) { return c.open(ta, u, "f1", inner) },
		"other version":    func() (string, bool) { return c.open(ta, u, "f1", "v2."+strings.TrimPrefix(sealed, "v1.")) },
		"swapped position": func() (string, bool) {
			return c.open(ta, u, "f1", strings.Replace(sealed, "1780000000000000", "1780000000000001", 1))
		},
		"too long": func() (string, bool) { return c.open(ta, u, "f1", sealed+strings.Repeat("a", maxCursorLen)) },
		"empty":    func() (string, bool) { return c.open(ta, u, "f1", "") },
	} {
		if got, ok := try(); ok || got != "" {
			t.Errorf("%s: opened as %q", name, got)
		}
	}
}

func TestCursorFieldsCannotBeShiftedAcrossTheirSeparators(t *testing.T) {
	ta, _, u, _ := mustIDs(t)
	c := cursorCodec{key: []byte("0123456789abcdef0123456789abcdef")}
	const inner = "1780000000000000.00000000-0000-4000-8000-000000000001"
	sealed := c.seal(ta, u, "a|b", inner)
	if _, ok := c.open(ta, u, "a", sealed); ok {
		t.Fatal("a different filter digest opened the cursor")
	}
	if _, ok := c.open(ta, u, "a|b\x00", sealed); ok {
		t.Fatal("a digest with a separator opened the cursor")
	}
}
