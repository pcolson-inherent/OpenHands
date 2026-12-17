// Package access is the pure decision core of the managed mode permission
// model (issue #9). It answers one question: may this verified account perform
// this action, in this tenant, on this resource, right now?
//
// The package has no I/O. It never reads a request, a header, a database or
// kagent. The caller loads the facts from the authoritative stores (tenant,
// membership and resource records, plus what kagent reports) and passes them
// to Decide. It defines no network contract and is not wired to any route yet.
//
// Rules, in evaluation order. The first failing rule denies:
//
//  1. Default deny. Unknown action, malformed record or unknown value: deny.
//  2. The tenant named by the caller, the tenant record and every resource
//     record (session, membership target) must be the same tenant.
//  3. The actor needs a membership of that very tenant, for that very actor,
//     with a known role. A membership of another tenant never counts.
//  4. A personal tenant belongs to its recorded owner alone. No other account
//     and no other role may act in it, whatever the actor holds elsewhere.
//  5. An archived group refuses all activity except viewing it and leaving it.
//  6. The role must be allowed the action (matrix.go). Group-only actions are
//     refused in a personal tenant.
//  7. Action rules: conversations are private to their creator until explicitly
//     shared; no role, administrator included, gets implicit access to the
//     private conversation of another account; membership changes cannot
//     elevate (no self change, no owner creation outside a transfer).
//  8. The effective permission is the most restrictive of the gateway role and
//     what kagent grants. If kagent is unavailable, nothing that needs it is
//     allowed and there is no fallback.
package access
