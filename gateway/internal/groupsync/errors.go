package groupsync

import "errors"

// Sentinel outcomes of claims validation, mapping configuration and storage.
// Their text is static: it never contains an issuer, a subject, a group, a
// tenant or the text of a store failure. Unknown adapter errors are collapsed
// to ErrUnavailable; there is no degraded mode.
var (
	// ErrInvalidClaims reports a verified claims record that cannot key an account.
	ErrInvalidClaims = errors.New("groupsync: invalid verified claims")
	// ErrInvalidMapping reports a mapping entry that would widen access or is ambiguous.
	ErrInvalidMapping = errors.New("groupsync: invalid mapping")
	// ErrInvalidGrant reports a synchronized grant the storage must refuse.
	ErrInvalidGrant = errors.New("groupsync: invalid synchronized grant")
	// ErrAccountNotFound reports an issuer/subject pair with no provisioned account.
	// Reconciliation refuses and writes nothing.
	ErrAccountNotFound = errors.New("groupsync: account not found")
	// ErrInvalidTarget reports a grant targeting a missing or personal tenant.
	ErrInvalidTarget = errors.New("groupsync: target tenant is not a group tenant")
	// ErrUnavailable reports a storage outage or an exhausted transaction conflict.
	// The caller must fail closed; the underlying cause stays reachable with
	// errors.Unwrap but is never part of Error().
	ErrUnavailable = errors.New("groupsync: unavailable")
	// ErrRetry reports a transaction conflict that may be retried from the start.
	ErrRetry = errors.New("groupsync: transaction conflict")
)

type unavailableError struct{ cause error }

func (e *unavailableError) Error() string        { return ErrUnavailable.Error() }
func (e *unavailableError) Unwrap() error        { return e.cause }
func (e *unavailableError) Is(target error) bool { return target == ErrUnavailable }
