package provision

import "fmt"

// Policy selects which tenants a verified account is provisioned with.
// The zero value is invalid: the deployment must choose explicitly.
type Policy string

const (
	// PolicyPersonal gives every account one private personal tenant.
	PolicyPersonal Policy = "personal"
	// PolicyGroups creates no personal tenant. Access comes only from the
	// verified groups, handled by the group service.
	PolicyGroups Policy = "groups"
	// PolicyBoth gives a personal tenant and exposes the verified groups.
	PolicyBoth Policy = "both"
)

// ParsePolicy accepts exactly "personal", "groups" or "both". There is no
// default and no case folding: a typo must stop the gateway, not widen access.
func ParsePolicy(s string) (Policy, error) {
	p := Policy(s)
	if !p.valid() {
		return "", fmt.Errorf("%w: want personal, groups or both", ErrInvalidPolicy)
	}
	return p, nil
}

func (p Policy) valid() bool {
	return p == PolicyPersonal || p == PolicyGroups || p == PolicyBoth
}

func (p Policy) personal() bool { return p == PolicyPersonal || p == PolicyBoth }
func (p Policy) groups() bool   { return p == PolicyGroups || p == PolicyBoth }
