// Package tenant defines the tenant identifier the gateway accepts from clients.
package tenant

import (
	"errors"
	"regexp"
)

var canonical = regexp.MustCompile(`\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z`)

const nilUUID = "00000000-0000-0000-0000-000000000000"

// ErrInvalidID reports a tenant identifier that is not a canonical UUID.
var ErrInvalidID = errors.New("tenant id must be a canonical lowercase UUID")

// ID is a validated tenant UUID. The zero value is not a valid tenant.
type ID struct{ value string }

// Parse accepts only the canonical lowercase 8-4-4-4-12 form so that one
// tenant has exactly one textual representation (no aliasing in checks, logs
// or cache keys). The nil UUID is rejected.
func Parse(s string) (ID, error) {
	if !canonical.MatchString(s) || s == nilUUID {
		return ID{}, ErrInvalidID
	}
	return ID{value: s}, nil
}

// String returns the canonical textual form.
func (id ID) String() string { return id.value }
