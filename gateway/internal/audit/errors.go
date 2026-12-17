package audit

import "errors"

// Errors of the package. They carry no user data and are safe to log.
var (
	// ErrInvalidEntry reports an entry or identifier that does not fit its type.
	ErrInvalidEntry = errors.New("audit: invalid entry")
	// ErrInvalidQuery reports a malformed query or cursor.
	ErrInvalidQuery = errors.New("audit: invalid query")
	// ErrInvalidRetention reports a retention period outside its bounds.
	ErrInvalidRetention = errors.New("audit: invalid retention")
	// ErrForbidden reports a refused read. It never says why.
	ErrForbidden = errors.New("audit: forbidden")
	// ErrUnavailable reports a dependency (store, authorizer) that failed. The
	// request is refused: there is no fallback.
	ErrUnavailable = errors.New("audit: unavailable")
	// ErrIsolation reports a store that returned an event outside the queried
	// tenant. Nothing is returned to the caller.
	ErrIsolation = errors.New("audit: store returned an event of another tenant")
	// ErrDuplicate is returned by a store that already holds the event id.
	ErrDuplicate = errors.New("audit: duplicate event id")
)
