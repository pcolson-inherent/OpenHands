package groups

import "errors"

// Sentinel outcomes used by the service and storage ports. The HTTP layer maps
// them onto the gateway problem contract; any other error fails closed.
var (
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrInvalidTenant   = errors.New("invalid tenant id")
	ErrInvalidName     = errors.New("invalid group name")
	ErrForbidden       = errors.New("forbidden")
	ErrNotFound        = errors.New("group not found")
	ErrArchived        = errors.New("group archived")
	ErrUnavailable     = errors.New("unavailable")
)

// classifyStorageError keeps the public contract closed: known domain outcomes
// are returned as canonical sentinels, and every unclassified adapter failure
// becomes ErrUnavailable so upstream details can never escape to a client.
func classifyStorageError(err error) error {
	if err == nil {
		return nil
	}
	for _, known := range []error{
		ErrNotFound,
		ErrForbidden,
		ErrArchived,
		ErrInvalidTenant,
		ErrInvalidName,
	} {
		if errors.Is(err, known) {
			return known
		}
	}
	return ErrUnavailable
}
