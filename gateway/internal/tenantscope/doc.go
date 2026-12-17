// Package tenantscope gives every managed-mode request one tenant context that
// lives exactly as long as one PostgreSQL transaction (issue #12).
//
// # One request, one scope
//
// Scoper.Run is the only way to obtain a Scope. For each call it:
//
//  1. opens a transaction;
//  2. resolves the verified identity (issuer, subject) to the gateway account,
//     and reads the tenant and the account's membership in that tenant from
//     PostgreSQL, in one statement that touches no other tenant. Nothing is
//     remembered between requests, so a removed member or a changed role is
//     seen by the next request;
//  3. applies the deployment policy (personal, groups, both);
//  4. reads the archived state of the group (GroupArchive, tenants.archived_at of
//     migration 0002) in the same transaction, under a share lock of the tenant
//     row, and rereads membership to observe changes committed during the wait;
//  5. calls access.Decide with those facts. Its refusal is final;
//  6. sets the transaction-local settings gateway.tenant_id and
//     gateway.user_id, then runs the callback;
//  7. commits when the callback returns nil and rolls back otherwise, and
//     closes the Scope.
//
// The tenant is the UUID of the request path (tenant.ID). It never comes from a
// header, a cookie, the body or a previous request, and it is held by the Scope
// value, never by a package variable, a context key or a connection.
//
// # What stops a cross-tenant read
//
// Three layers, each enough to stop the others' mistakes:
//
//   - Scope.Query, Exec and QueryRow bind the tenant as $1 of every statement
//     and refuse a statement that never mentions $1. The caller cannot pass
//     another tenant: its own arguments start at $2.
//   - The settings are SET LOCAL, so they disappear at commit or rollback. A
//     pooled connection reused for another tenant, or for no scope at all,
//     carries no tenant. A table owned by a resource service declares a row
//     level security policy on gateway.tenant_id, so even a statement that
//     forgets its filter returns only the tenant of the scope. The application
//     role must not own the table and must not bypass row level security.
//   - Resource tables reference each other and the memberships with composite
//     keys that start with tenant_id, so a row cannot point to a resource of
//     another tenant. These constraints belong to the migration of the table's
//     owner (this package changes no migration).
//
// A Scope fails with ErrScopeClosed once its request ended, and a cursor opened
// by it stops yielding rows, so a retained handle reveals nothing.
//
// # Pagination and cache
//
// Scope.EncodeCursor signs a position with a key held by the Scoper and binds it
// to the tenant and the account of the Scope. A cursor replayed in another
// tenant, by another account, or altered, is ErrInvalidCursor. Cache keeps
// values per (tenant, account, rights, key); it can only be read or written
// through an open Scope, so a refused or revoked member never reaches it, and
// the rights (the membership row and the archived state, read from PostgreSQL
// for each request) are part of the key: after a removal and readmission, a
// demotion or an archive, an entry built earlier is never served.
//
// # The agents route
//
// httpapi.Authorizer is asked for tenant.view, which an archived group still
// allows. Scoper.Catalog wraps the kagent catalog so that the route also decides
// agent.list, with the archive, the role and the kagent ceiling, and calls the
// catalog inside the scope. Wire Scoper.Authorize as the Authorizer and
// Scoper.Catalog as the Catalog.
//
// # What this package does not do
//
// It mounts no route, owns no table, writes no migration and does not call
// kagent. Kagent facts (access.Kagent) come from the caller, directly or through
// a KagentSource, and a zero value means unavailable. A scope is verified when it opens: a membership
// removed during a long request takes effect on the next request, and live
// streams must be cut by their own owner (issue #18).
package tenantscope
