package memberships

import (
	"errors"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
)

// Outcomes of the membership operations. Their text is static: it never holds
// an account id, a tenant id or the text of a database failure.
var (
	// ErrForbidden is the refusal of access.Decide, including a tenant that
	// does not exist or in which the actor has no membership. Use errors.As
	// with *DeniedError for the closed reason code.
	ErrForbidden = errors.New("memberships: forbidden")
	// ErrNotFound reports that the account to add does not exist. It is only
	// returned to an actor already authorised to add members.
	ErrNotFound = errors.New("memberships: account not found")
	// ErrOwnerMustTransfer reports that an owner asked to leave. An owner
	// transfers ownership first.
	ErrOwnerMustTransfer = errors.New("memberships: an owner must transfer ownership before leaving")
	// ErrLastOwner reports a change that would leave a group without owner.
	ErrLastOwner = errors.New("memberships: a group must keep an owner")
	// ErrSyncedMembership reports a manual change that would touch an active
	// synchronized membership (issue #11, Config.GroupSync): change it,
	// remove it, leave it, hand it ownership or raise it. Those memberships
	// follow the identity provider groups. It is returned only to an actor
	// already authorised by access.Decide; nothing was written.
	ErrSyncedMembership = errors.New("memberships: an active synchronized membership cannot be changed manually")
	// ErrConflict reports a change that lost a race against another writer or
	// broke a database invariant. Nothing was written.
	ErrConflict = errors.New("memberships: conflict")
	// ErrUnavailable reports that the operation could not be decided or
	// completed (database failure, archive state unknown). There is no
	// fallback: nothing was written. The cause is reachable with errors.Unwrap
	// but is not part of Error().
	ErrUnavailable = errors.New("memberships: unavailable")
)

// ReasonGroupsDisabled is the DeniedError reason when the account policy has no
// groups (personal). It is a log code like the access reasons and, like them,
// is never shown to a client: the HTTP answer is the common 403.
const ReasonGroupsDisabled access.Reason = "groups_disabled"

// DeniedError is an ErrForbidden carrying the decision reason. Reasons are a
// closed set of codes with no user data, safe to log. They must not be shown
// to clients: they distinguish cases an outsider must not tell apart.
type DeniedError struct{ Reason access.Reason }

func (e *DeniedError) Error() string        { return ErrForbidden.Error() }
func (e *DeniedError) Is(target error) bool { return target == ErrForbidden }

// unavailableError hides the cause text but keeps it for errors.Is/As.
type unavailableError struct{ cause error }

func (e *unavailableError) Error() string        { return ErrUnavailable.Error() }
func (e *unavailableError) Unwrap() error        { return e.cause }
func (e *unavailableError) Is(target error) bool { return target == ErrUnavailable }

func unavailable(cause error) error { return &unavailableError{cause: cause} }

// conflictError hides the cause text but keeps it for errors.Is/As.
type conflictError struct{ cause error }

func (e *conflictError) Error() string        { return ErrConflict.Error() }
func (e *conflictError) Unwrap() error        { return e.cause }
func (e *conflictError) Is(target error) bool { return target == ErrConflict }

func conflict(cause error) error { return &conflictError{cause: cause} }
