package groups

import (
	"context"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Storage is the persistence port for group tenants. Implementations must:
//
//   - scope every method to tenant kind 'group' and return ErrNotFound for a
//     personal tenant, an unknown group or a non-member (never leaking which);
//   - create the group and its owner membership in one transaction in
//     CreateGroupWithOwner, rolling both back on failure and never creating a
//     group without its owner;
//   - enforce the active/role predicates atomically inside UpdateGroupName and
//     ArchiveGroup (not only in the service): rename requires an owner or admin
//     membership and an active group (ErrArchived when archived); archive
//     requires an owner membership (administrators and other members get
//     ErrForbidden) and is idempotent for an owner on an already archived
//     group;
//   - return only groups the member belongs to from ListGroupsForMember, with
//     archived groups included and personal tenants excluded;
//   - return the sentinel errors of this package for expected outcomes and any
//     other error for outages; the service turns unknown errors into
//     ErrUnavailable.
type Storage interface {
	CreateGroupWithOwner(ctx context.Context, group Group, owner Identity, ownerRole Role) (Group, error)
	GetGroupForMember(ctx context.Context, groupID tenant.ID, member Identity) (Group, Role, error)
	UpdateGroupName(ctx context.Context, groupID tenant.ID, actor Identity, name string, updatedAt time.Time) (Group, error)
	ArchiveGroup(ctx context.Context, groupID tenant.ID, actor Identity, archivedAt time.Time) (Group, error)
	ListGroupsForMember(ctx context.Context, member Identity) ([]GroupMembership, error)
}

// CreationAuthorizer is the explicit creation policy. Creation is allowed only
// when AuthorizeGroupCreation returns nil; nil authorizer is refused by
// NewService and any non-nil error denies. ErrUnavailable maps to a 503.
type CreationAuthorizer interface {
	AuthorizeGroupCreation(ctx context.Context, actor Identity) error
}

// CreationAuthorizerFunc adapts a function to CreationAuthorizer.
type CreationAuthorizerFunc func(ctx context.Context, actor Identity) error

// AuthorizeGroupCreation implements CreationAuthorizer.
func (f CreationAuthorizerFunc) AuthorizeGroupCreation(ctx context.Context, actor Identity) error {
	return f(ctx, actor)
}

// DenyAllCreation is the fail-closed default creation policy.
type DenyAllCreation struct{}

// AuthorizeGroupCreation always refuses.
func (DenyAllCreation) AuthorizeGroupCreation(context.Context, Identity) error {
	return ErrForbidden
}

// CreationAllowlist explicitly authorizes the listed verified identities.
type CreationAllowlist map[Identity]struct{}

// NewCreationAllowlist builds an explicit allowlist of identities allowed to
// create groups. An empty allowlist denies everyone.
func NewCreationAllowlist(identities ...Identity) CreationAllowlist {
	allow := make(CreationAllowlist, len(identities))
	for _, id := range identities {
		allow[id] = struct{}{}
	}
	return allow
}

// AuthorizeGroupCreation allows only listed identities.
func (a CreationAllowlist) AuthorizeGroupCreation(_ context.Context, actor Identity) error {
	if _, ok := a[actor]; ok {
		return nil
	}
	return ErrForbidden
}
