package memberships

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Journal is the optional trace of the membership mutations (issue #27). It is
// a port: this file does not import the audit package, so the package builds
// and behaves as before when no journal is given. AuditJournal
// (journal_audit.go) is the implementation over the audit journal and its
// PostgreSQL store.
//
// The service reports two kinds of event, and never anything else:
//
//   - an allowed mutation, RecordAllowed, written through the very transaction
//     that changes the memberships, so that both commit together or neither
//     does;
//   - a refusal of the access core by an existing tenant, RecordDenied,
//     written after that transaction was rolled back, through the pool.
//
// Nothing a client sends reaches an entry: it holds typed identifiers taken
// from the server-side session and the path, a closed action and reason, and
// the roles involved.
type Journal interface {
	// RecordAllowed writes the entry of a mutation through tx, the transaction
	// of the change. An error rolls the change back (ErrUnavailable): there is
	// no change without its trace.
	RecordAllowed(ctx context.Context, tx DBTX, e JournalEntry) error
	// RecordDenied writes the entry of a refusal through db, a pool: the
	// transaction of the refused call is already rolled back and holds no
	// connection or lock. The refusal stands whatever the outcome, so the
	// service ignores the error; an implementation reports it on its own.
	RecordDenied(ctx context.Context, db DBTX, e JournalEntry) error
	// Ready reports at mount time whether the journal can be written on db.
	Ready(ctx context.Context, db DBTX) error
}

// JournalEntry describes one mutation or one refusal.
type JournalEntry struct {
	// Correlation is the server-side id of the request (see WithCorrelation).
	Correlation string
	// Actor is the account of the server-side session.
	Actor access.UserID
	// Tenant is the group the request is about.
	Tenant tenant.ID
	// Action is the access action: membership.add, membership.change_role,
	// membership.remove, membership.leave or ownership.transfer.
	Action access.Action
	// Reason is the closed refusal code of access.Decide for RecordDenied, and
	// empty for RecordAllowed.
	Reason access.Reason
	// Target is the account whose membership the action concerns: the account
	// added, changed, removed or promoted, or the actor for a departure.
	Target access.UserID
	// PreviousRole and NewRole are the roles of Target before and after (or
	// requested, for a refusal). They are empty when they do not apply, and
	// always one of the four stored roles otherwise.
	PreviousRole, NewRole access.Role
}

// ServiceOption customises NewService.
type ServiceOption func(*Service) error

// WithJournal activates the journal of the membership mutations. It is the
// only way to turn it on: a Service built without it writes nothing and
// needs nothing but migrations 0001 and 0002. A nil journal is refused rather
// than ignored, so that a miswired activation cannot pass for a disabled one.
func WithJournal(j Journal) ServiceOption {
	return func(s *Service) error {
		if j == nil {
			return errors.New("memberships: WithJournal needs a journal")
		}
		s.journal = j
		return nil
	}
}

type correlationKey struct{}

// WithCorrelation returns a context carrying the correlation id of the
// request, which the journal entries of this call will use. NewHandler sets it
// from the X-Request-Id it issues. The id must be a value the server made:
// lowercase hexadecimal and dashes, 16 to 64 characters. Anything else is
// replaced by a fresh id, so a text a client supplied cannot be written.
func WithCorrelation(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, correlationKey{}, id)
}

var correlationSyntax = regexp.MustCompile(`\A[0-9a-f-]{16,64}\z`)

// correlationFor returns the correlation id of ctx when it has the server's
// shape, else a new random one.
func correlationFor(ctx context.Context) string {
	if id, ok := ctx.Value(correlationKey{}).(string); ok && correlationSyntax.MatchString(id) {
		return id
	}
	return newCorrelationID()
}

func newCorrelationID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// deniedTimeout bounds the write of a refusal, which runs even if the request
// was cancelled in the meantime.
const deniedTimeout = 5 * time.Second

// entry builds the journal entry of o. facts supplies the role the target had
// when the decision was taken.
func (o op) entry(corr string, f facts, reason access.Reason) JournalEntry {
	e := JournalEntry{Correlation: corr, Actor: o.actor, Tenant: o.tenant, Action: o.action, Reason: reason}
	switch o.action {
	case access.ActionMembershipLeave:
		e.Target = o.actor
		return e
	}
	if o.target != nil {
		e.Target = *o.target
	}
	if f.target != nil {
		// An allowed change reports the role of the manual row it moved; a
		// refusal reports the role the decision saw, the effective one.
		prev := f.target.Role
		if reason == "" {
			prev = f.targetHeld.manual
		}
		e.PreviousRole = knownRole(prev)
	}
	switch o.action {
	case access.ActionMembershipAdd, access.ActionMembershipChangeRole:
		e.NewRole = knownRole(o.newRole)
	case access.ActionOwnershipTransfer:
		e.NewRole = access.RoleOwner
	}
	return e
}

// knownRole keeps the four stored roles and drops anything else, so that a
// role a caller invented is never copied into an entry.
func knownRole(r access.Role) access.Role {
	switch r {
	case access.RoleOwner, access.RoleAdmin, access.RoleMember, access.RoleReader:
		return r
	}
	return ""
}
