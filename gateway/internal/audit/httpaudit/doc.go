// Package httpaudit serves the consultation of the audit journal (issue #27):
//
//	GET /v1/tenants/{tenant_id}/audit
//	    ?limit=1..500 &cursor=... &since=RFC3339 &until=RFC3339
//	    &actor=<uuid> &operation=<closed set> &outcome=allow|deny
//
// The managed gateway registers Pattern behind session middleware.
//
// # Answer
//
// 200 {"tenant_id", "retention_days", "events": [...], "next_cursor"}. An event
// has exactly the typed fields of audit.Event: id, time (UTC), correlation_id,
// actor_id, operation, outcome, reason, resource {type, id}, and the two roles
// of a membership change. Newest first. next_cursor is absent on the last page.
// Errors are application/problem+json with a closed code: unauthenticated 401,
// invalid_tenant, invalid_query, invalid_cursor 400, forbidden 403,
// method_not_allowed 405, not_found 404, unavailable 503.
//
// # Who may read
//
// The route refuses by default. It answers only when all of these hold, each
// read again from PostgreSQL at every request, with no cache:
//
//   - the server-side session (httpapi.Authenticator) resolves to an account of
//     external_references, by (issuer, subject) byte for byte;
//   - the account policy exposes groups (provision.Policy "groups" or "both";
//     "personal" closes the route);
//   - the tenant exists, is a group (a personal tenant is never readable, not
//     even by its owner) and is not archived (an archived group is not
//     readable either: this differs from the audit package, whose default
//     authorizer keeps archived tenants readable);
//   - the account is an owner or an admin of that very tenant
//     (audit.CheckReadMembership).
//
// Every refusal is the same 403, whatever the cause: an outsider cannot tell a
// missing tenant from a personal space, an archived group, a tenant they are
// not in or a role that may not read. The closed reason is written in the
// journal of the targeted tenant (never in the requester's), where its owners
// and admins see it. Nothing the client sends is read as identity, tenant,
// correlation id or destination: the request id the gateway generates is the
// correlation id of every event of the request.
//
// # Tracing
//
// audit.Reader does the work: a refusal is traced (audit.read, deny), a read is
// traced (audit.read, allow) before any event is returned, and if that trace
// cannot be written the read fails with 503. A malformed query by a refused
// account is a traced 403, not a 400, so that parameters cannot be probed
// without authorization. A malformed query by an authorized account is a 400
// and is not traced. A refusal stays a refusal when its trace cannot be
// written.
//
// # Repeated refusals
//
// A refusal is traced once per account, operation and reason in a time window
// (Config.DenialWindow, one hour by default); the repeats only raise a counter.
// The first refusal comes back in the journal with repeat_count and
// last_repeat_at, so the 1 + repeat_count refusals of the window can be
// verified. Authorized reads keep one event each. The answer to a refusal is the
// same 403 whether the refusal is the first or a counted one, and whether the
// journal can be written or not. Config.Metrics counts the refusals written, the
// refusals counted and the writes that failed, apart from each other.
//
// # Pagination
//
// next_cursor is "v1." + the store cursor + "." + an HMAC-SHA256 over a domain
// label, the tenant, the account, the filters (since, until, actor, operation,
// outcome; not the page size) and the store cursor, keyed with Config.CursorKey.
// A cursor replayed by another account, on another tenant, with other filters,
// altered, truncated or unsigned is a 400 invalid_cursor. The page size may
// change between pages. A cursor carries no expiry: it can only move through
// the journal of the tenant it was sealed for, to an account that is
// authorized again at every request, and retention is applied at every page.
//
// # Retention
//
// Config.Retention is mandatory and its zero value is refused, so the period is
// always a deliberate choice (audit.NewRetention or audit.ParseRetentionDays
// with a non-empty value). It must equal the period of the platform purge job.
// Events older than the period are not returned even if still stored, whatever
// since says, and the period is announced as retention_days.
//
// # Database role
//
// The handler needs SELECT on external_references, tenants and memberships,
// SELECT and INSERT on audit_events and SELECT, INSERT and UPDATE on
// audit_denial_windows. Sync also requires migration 0011 and SELECT on
// effective_memberships. Tests verify the restricted role cannot modify
// existing events or purge them. Apply 0001, 0002, 0027 and 0046 first.
//
// # Tests
//
// The tests start an ephemeral PostgreSQL container (postgres:18-alpine, or
// POSTGRES_IMAGE) on 127.0.0.1, with a random name, port and password, a tmpfs
// data directory and no volume, one database per test, removed at the end.
// Without Docker they skip; AUDIT_PG_REQUIRED=1 fails instead.
//
//	AUDIT_PG_REQUIRED=1 go test -race -count=1 ./internal/audit/httpaudit
//
// # Limits
//
//   - Tenant and role share one SQL snapshot. Changes after authorization apply on the next request.
//   - A refusal on an unknown tenant id is written in a journal nobody can read.
//     The refusals of one account for one tenant are bounded (one event and a
//     count per window), but an account that varies the tenant id still gets a
//     first event for each. A rate limit belongs in front of the route.
//   - The route does not depend on kagent, like Reader.
//   - A single signing key, no rotation: changing it invalidates cursors in flight.
//   - Only GET is served (no HEAD).
package httpaudit
