// Package groups implements group-tenant lifecycle rules for the managed-mode
// gateway: creation (with an atomic initial owner and explicit authorization),
// rename, listing, archival and the activity gate for archived groups.
//
// The package is transport- and storage-agnostic: persistence is behind
// Storage and HTTP handlers receive a server-verified identity from an
// Authenticator. No browser-supplied identity header is trusted, no personal
// tenant is mutable through these operations, and no kagent or local-mode
// execution is performed here. See README.md for the branching contracts.
package groups

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

const maxGroupNameRunes = 100

// Identity is a server-verified user, identified by the OIDC issuer/subject
// pair. It must come from the server-side Authenticator, never from a request
// header, query parameter or body field.
type Identity struct {
	Issuer  string
	Subject string
}

// Valid reports whether both identity components are present. The values are
// keyed as given; the service never trusts an unverified caller to supply them.
func (i Identity) Valid() bool {
	return strings.TrimSpace(i.Issuer) != "" && strings.TrimSpace(i.Subject) != ""
}

// TenantKind mirrors the two tenant types of the data contract.
type TenantKind string

const (
	// KindGroup is a group tenant administered through this package.
	KindGroup TenantKind = "group"
	// KindPersonal is a private personal tenant. Group operations must never
	// read or mutate it.
	KindPersonal TenantKind = "personal"
)

// Role is a membership role. Group lifecycle distinguishes rename (owner or
// admin) from archive (owner only), matching the issue #9 permission matrix;
// the full resource matrix lives in the access package.
type Role string

const (
	RoleOwner  Role = "owner"
	RoleAdmin  Role = "admin"
	RoleMember Role = "member"
	RoleReader Role = "reader"
)

// CanRenameGroup reports whether a membership may rename a group. Both owners
// and administrators may rename; members and readers may not.
func (r Role) CanRenameGroup() bool {
	return r == RoleOwner || r == RoleAdmin
}

// CanArchiveGroup reports whether a membership may archive a group. Archiving
// is reserved to the owner; administrators cannot archive.
func (r Role) CanArchiveGroup() bool {
	return r == RoleOwner
}

// CanManageGroup is kept as the rename-management predicate. Archive rights
// are deliberately narrower and must be checked with CanArchiveGroup.
func (r Role) CanManageGroup() bool {
	return r.CanRenameGroup()
}

// Group is a group tenant. ID is the stable UUID and never changes on rename.
type Group struct {
	ID         tenant.ID
	Kind       TenantKind
	Name       string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	ArchivedAt *time.Time
}

// Archived reports whether the group refuses new activity.
func (g Group) Archived() bool { return g.ArchivedAt != nil }

// GroupMembership is a group together with the caller's role, used by lists.
type GroupMembership struct {
	Group Group
	Role  Role
}

// normalizeGroupName trims outer whitespace, rejects control characters and
// invalid UTF-8, and limits the name to maxGroupNameRunes runes.
func normalizeGroupName(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", ErrInvalidName
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", ErrInvalidName
		}
	}
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", ErrInvalidName
	}
	count := 0
	for range name {
		count++
		if count > maxGroupNameRunes {
			return "", ErrInvalidName
		}
	}
	return name, nil
}
