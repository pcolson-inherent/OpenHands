// Package provision creates the gateway account and its private personal
// tenant when a user logs in, in one idempotent transaction.
//
// # Identity
//
// An account is designated only by the OIDC pair (issuer, subject) of the
// verified ID token, compared byte for byte. The gateway stores no email and
// no name: Identity has no field for them, so an email can neither find, match
// nor merge an account, and changing it at the identity provider keeps the same
// account and the same space. The only personal data kept is the pair itself.
//
// # Policies
//
//	personal  one private personal tenant per account
//	groups    no personal tenant; the verified groups are returned for the group service
//	both      personal tenant and groups
//
// The policy is explicit (ParsePolicy has no default). Changing it never
// deletes data: a personal tenant created under "both" is kept but is not
// reported under "groups", and is reported again, unchanged, if "personal" or
// "both" comes back.
//
// # What this package does not do
//
// It maps no group to a tenant, adds no member to any tenant, contains no SQL
// and does not call kagent: managed-mode execution still goes only through
// kagent, and tenant authorization is decided elsewhere from stored
// memberships, not from the result of this call.
//
// # Storage
//
// Store is the seam to the storage. Subpackage pgstore implements it on the #4
// schema (users, external_references, tenants, memberships) with database/sql;
// the schema itself guards the invariants: unique (issuer, subject), one
// personal tenant per account, a personal tenant whose only member is its owner
// and no account without its external reference at commit. Concurrent logins of
// one identity end with one account and one personal tenant, and the losing
// transaction leaves no orphan account. provisiontest.RunStoreContract is the
// conformance suite any Store must pass; pgstore runs it against an ephemeral
// PostgreSQL container.
//
// # Session wiring
//
// NewSessionCreator wraps the session layer (#6) as an oidc.SessionCreator. It
// provisions the verified login first and only then delegates, with the Result
// available through ResultFromContext. Any provisioning error is returned and no
// session is created: ErrInvalidIdentity is a refusal, ErrUnavailable is a 503,
// never a session without a tenant and never a fallback. The wrapper is not
// mounted here: routes are wired by the caller. The configured policy string
// must go through ParsePolicy at startup so that a typo stops the gateway.
//
// # Confidentiality
//
// Identity prints as a placeholder with fmt and slog. Errors returned here
// have static text: no issuer, subject, group nor store message. The
// store cause stays reachable with errors.Unwrap for the operator. Tenant and
// account ids are random UUIDv4, never derived from claims.
package provision
