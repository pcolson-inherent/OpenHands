package groups

import (
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

func TestNewUUIDProducesCanonicalVersion4Identifiers(t *testing.T) {
	seen := make(map[string]struct{}, 200)
	for i := 0; i < 200; i++ {
		id, err := newUUID()
		if err != nil {
			t.Fatalf("newUUID: %v", err)
		}
		raw := id.String()
		if len(raw) != 36 {
			t.Fatalf("uuid length = %d (%q), want 36", len(raw), raw)
		}
		if raw[14] != '4' {
			t.Fatalf("uuid %q is not version 4", raw)
		}
		if raw[19] != '8' && raw[19] != '9' && raw[19] != 'a' && raw[19] != 'b' {
			t.Fatalf("uuid %q has an invalid RFC 4122 variant", raw)
		}
		if _, err := tenant.Parse(raw); err != nil {
			t.Fatalf("generated uuid %q rejected by tenant.Parse: %v", raw, err)
		}
		if _, duplicate := seen[raw]; duplicate {
			t.Fatalf("duplicate uuid generated: %q", raw)
		}
		seen[raw] = struct{}{}
	}
}
