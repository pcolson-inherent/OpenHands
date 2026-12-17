package groupsync

import (
	"fmt"
	"sort"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Mapping authorizes one exact OIDC group identifier from one exact issuer to
// one group tenant, with a maximum role. The zero role and RoleOwner are
// refused: synchronization can never create or grant ownership.
type Mapping struct {
	Issuer   string
	GroupID  string
	TenantID tenant.ID
	MaxRole  access.Role
}

type mappingKey struct {
	issuer  string
	groupID string
}

// MappingTable is an immutable exact-match table keyed by (issuer, group id).
// Unknown issuers and unknown groups map to nothing; there are no wildcards,
// prefixes or fallback entries.
type MappingTable struct {
	entries map[mappingKey]Mapping
}

// NewMappingTable validates and copies explicit mappings. It refuses owner
// ceilings, unknown roles, malformed keys or tenants and duplicate keys so
// that a typo stops the gateway instead of widening access.
func NewMappingTable(entries ...Mapping) (*MappingTable, error) {
	table := &MappingTable{entries: make(map[mappingKey]Mapping, len(entries))}
	for i, m := range entries {
		if err := validExactKey(m.Issuer, maxIssuerLen); err != nil {
			return nil, fmt.Errorf("%w: entry %d issuer %s", ErrInvalidMapping, i, err)
		}
		if err := validExactKey(m.GroupID, maxGroupIDLen); err != nil {
			return nil, fmt.Errorf("%w: entry %d group %s", ErrInvalidMapping, i, err)
		}
		if _, err := tenant.Parse(m.TenantID.String()); err != nil {
			return nil, fmt.Errorf("%w: entry %d tenant is not a canonical UUID", ErrInvalidMapping, i)
		}
		if !CanSyncRole(m.MaxRole) {
			return nil, fmt.Errorf("%w: entry %d max role is not allowed for synchronization", ErrInvalidMapping, i)
		}
		k := mappingKey{issuer: m.Issuer, groupID: m.GroupID}
		if _, duplicate := table.entries[k]; duplicate {
			return nil, fmt.Errorf("%w: duplicate issuer and group entry", ErrInvalidMapping)
		}
		table.entries[k] = m
	}
	return table, nil
}

// Lookup returns the mapping for an exact issuer and group identifier.
func (t *MappingTable) Lookup(issuer, groupID string) (Mapping, bool) {
	if t == nil {
		return Mapping{}, false
	}
	m, ok := t.entries[mappingKey{issuer: issuer, groupID: groupID}]
	return m, ok
}

// Len returns the number of explicit mappings.
func (t *MappingTable) Len() int {
	if t == nil {
		return 0
	}
	return len(t.entries)
}

// Entries returns a deterministic copy sorted by issuer then group id.
func (t *MappingTable) Entries() []Mapping {
	if t == nil || len(t.entries) == 0 {
		return nil
	}
	out := make([]Mapping, 0, len(t.entries))
	for _, m := range t.entries {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Issuer != out[j].Issuer {
			return out[i].Issuer < out[j].Issuer
		}
		return out[i].GroupID < out[j].GroupID
	})
	return out
}
