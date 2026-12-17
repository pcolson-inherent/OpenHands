// Package memberships implements the managed-mode membership management of
// the gateway (issue #10): add an existing account to a group, change a role,
// remove a member, leave a group and transfer ownership, each in one
// PostgreSQL transaction, with the HTTP handlers on top.
//
// Authorisation is not reimplemented here. Every operation loads the facts
// from the database (tenant, actor membership, target membership) and asks
// access.Decide (issue #9); the acting account comes from the server-side
// session, never from a request field. What this package adds is what a pure
// function cannot decide: the transactional guarantees.
//
//   - Serialization per tenant: the tenant row is locked first, so membership
//     operations of one group run one after the other and the facts Decide
//     used are still true when the write happens. Other groups are not
//     blocked.
//   - Last owner: demoting or deleting an owner membership re-counts the
//     owners under that lock and fails with ErrLastOwner; the deferred
//     triggers of migration 0001 re-check at commit as a backstop. Ownership
//     moves through TransferOwnership only: the target is promoted and the
//     actor becomes an admin in the same transaction.
//   - Leaving deletes the membership of that group only. The personal tenant,
//     the account and its other groups are untouched.
//   - Archive: Service requires an ArchiveGuard, called inside the transaction
//     under the tenant lock and failing closed (ErrUnavailable).
//     PostgresArchiveGuard reads tenants.archived_at (migration 0002), the
//     column the group lifecycle (issue #8) writes under the same row lock.
//   - Policy: the account policy is mandatory. "personal" closes every
//     operation before the database is read; "groups" and "both" open them.
//
// Identity: NewSessionAuthenticator maps the (issuer, subject) of the
// server-side session to the account stored in external_references.
// NewPostgresHandler assembles Service, guard, policy and authenticator for
// the orchestrator, which mounts the handler on Patterns without this package
// touching the global router.
//
// Group synchronization (optional, issue #11): Config.GroupSync or
// WithGroupSync make the service decide on the effective roles of migration 0011
// (strongest of the manual row and the active synchronized row) and protect an
// active synchronized membership from any manual change, removal, transfer and
// elevation (ErrSyncedMembership). Manual operations only write the manual row.
// It is off by default, which is the behaviour of issue #10 without migration
// 0011. List (GET /v1/tenants/{tenant_id}/members) shows the members of a group
// to its owners and admins with their roles and provenance, and no secret.
//
// These routes are local to the managed gateway and never call kagent.
// Journal (optional, issue #27): WithJournal or Config.Journal traces each
// allowed mutation through its own transaction (no change without its trace)
// and each refusal of the access core after the rollback. It is off unless
// given, and only journal_audit.go needs the audit package.
package memberships
