package audit

import (
	"context"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Appender is the write side of the store. The journal is append-only: this
// is the only way to add an event, and there is no update.
type Appender interface {
	// Append stores e. It returns ErrDuplicate if the id exists. It must not
	// return before the event is durable.
	Append(ctx context.Context, e Event) error
}

// Query selects events of one tenant, newest first.
type Query struct {
	// Tenant is required. A store refuses a query without it (ErrInvalidQuery)
	// and never returns an event of another tenant.
	Tenant tenant.ID
	// Since is inclusive and Until exclusive. The zero time leaves a side open.
	Since, Until time.Time
	// Actor, Operation and Outcome filter when set.
	Actor     access.UserID
	Operation Operation
	Outcome   Outcome
	// Limit is the page size, 1 to MaxPageSize. Zero means DefaultPageSize.
	Limit int
	// Cursor is the Next value of a previous page of the same query. It is
	// opaque, up to 128 characters of [A-Za-z0-9_.-]. A store answers a cursor
	// it did not issue with ErrInvalidQuery, or with events of Tenant only.
	Cursor string
}

// Page sizes.
const (
	DefaultPageSize = 100
	MaxPageSize     = 500
)

// Page is one page of results.
type Page struct {
	Events []Event
	// Next is empty on the last page.
	Next string
}

// Querier is the read side of the store.
type Querier interface {
	Query(ctx context.Context, q Query) (Page, error)
}

// Purger deletes expired events, platform wide. It is the only deletion the
// store offers.
type Purger interface {
	// DeleteBefore removes every event whose time is strictly before cutoff and
	// returns how many it removed.
	DeleteBefore(ctx context.Context, cutoff time.Time) (int64, error)
}

// Authorizer decides whether an account may read the journal of a tenant.
// Issue #12 connects it to the access layer.
type Authorizer interface {
	// AuthorizeRead returns nil to allow. It returns an error matching
	// ErrForbidden to refuse; any other error means the answer is unknown and
	// the read is refused as unavailable. It must evaluate the current state at
	// every call.
	AuthorizeRead(ctx context.Context, actor access.UserID, t tenant.ID) error
}

// MembershipSource loads a membership from the authoritative store.
type MembershipSource interface {
	// Membership returns the actor's membership in t, or nil when there is none.
	Membership(ctx context.Context, t tenant.ID, actor access.UserID) (*access.Membership, error)
}

// Recorder is what Reader needs from Logger.
type Recorder interface {
	Record(ctx context.Context, e Entry) (Event, error)
}
