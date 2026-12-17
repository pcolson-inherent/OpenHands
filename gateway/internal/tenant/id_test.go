package tenant_test

import (
	"testing"

	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

func TestParseAcceptsOnlyCanonicalLowercaseUUIDs(t *testing.T) {
	valid := "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	id, err := tenant.Parse(valid)
	if err != nil {
		t.Fatalf("Parse(%q) returned error: %v", valid, err)
	}
	if id.String() != valid {
		t.Fatalf("String() = %q, want %q", id.String(), valid)
	}

	rejected := map[string]string{
		"empty":            "",
		"uppercase":        "3F2C1D4E-5A6B-4C7D-8E9F-0A1B2C3D4E5F",
		"no dashes":        "3f2c1d4e5a6b4c7d8e9f0a1b2c3d4e5f",
		"braced":           "{3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f}",
		"urn":              "urn:uuid:3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f",
		"nil uuid":         "00000000-0000-0000-0000-000000000000",
		"slug":             "personal",
		"trailing space":   valid + " ",
		"path traversal":   "../3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f",
		"non hex":          "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5g",
		"too long":         valid + "0",
		"embedded newline": "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f\n",
	}
	for name, input := range rejected {
		t.Run(name, func(t *testing.T) {
			if _, err := tenant.Parse(input); err == nil {
				t.Fatalf("Parse(%q) succeeded, want error", input)
			}
		})
	}
}
