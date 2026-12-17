// Package spaces serves GET /v1/tenants: the spaces (tenants) the verified
// account may open, for the Canvas space selector (issue #19).
//
// # Contract
//
// The handler answers 200 with
//
//	{"tenants":[{"id":"<uuid>","kind":"personal","name":null,"role":"owner"},
//	            {"id":"<uuid>","kind":"group","name":"Plateforme","role":"member"}]}
//
// The top-level can_create_group field is present and true only when the
// policy exposes groups and GroupCreators allows this identity. Omission
// means creation is unavailable, regardless of the account’s memberships.
//
// Every entry has exactly id, kind, name and role. name is the group name
// (tenants.name, migration 0002) for a group and null for a personal space: the
// client shows its own translated label for it. An account without any space
// gets "tenants":[]. The order is deterministic: the personal space first, then
// the groups by name (ignoring case, then exact name), then by id.
//
// Errors are the RFC 9457 problems of package httpapi: 401 unauthenticated (with
// WWW-Authenticate), 405 method_not_allowed (GET and HEAD only), 404 not_found
// (any other path), 503 unavailable. Every response is Cache-Control: no-store.
//
// # What is listed
//
// One SQL statement joins the account of the identity (issuer, subject), its
// memberships and the tenants. The statement depends on the policy:
//
//   - personal: personal tenants only. It reads neither tenants.name nor
//     tenants.archived_at, so a deployment that stops at migration 0001 works.
//     It needs no archive filter: migration 0002 forbids archiving a personal
//     tenant, and without it nothing is archived;
//   - groups or both (provision.Policy): the groups, and the personal tenants for
//     both. They need migration 0002. An archived tenant (tenants.archived_at) is
//     excluded by the statement, so the name of an archived group never leaves
//     the database. Without 0002 the answer is a 503, never a list without names.
//
// With Config.GroupSync true and a policy that exposes groups, the statement
// reads the effective_memberships view of migration 0011 instead of memberships.
// The view keeps one row per account and tenant with the strongest active role
// from manual memberships and non-expired synchronized memberships, and ignores
// expired synchronized rows. Config.GroupSync false keeps the manual SQL of
// migration 0001; the personal policy keeps it too because synchronized rights
// never target a personal tenant.
//
// The name of a personal tenant or of a hidden kind is never read. In every
// case only the tenants that access.Decide allows the account to view
// (tenant.view) are kept, with the effective membership and the tenant exactly
// as stored. A refusal drops the entry silently.
//
// A removed member has no membership row, so the group, its id and its name are
// absent from the answer. Nothing is cached or kept between two requests.
//
// # Trust
//
// The identity comes only from the httpapi.Authenticator given to New. No
// header, query parameter or body is read. A failure of the Authenticator other
// than httpapi.ErrUnauthenticated, a database failure, or a stored value this
// package cannot interpret (an invalid id, a group without a name) is a 503
// with no detail: a list is never partial and never the result of a guess.
//
// This package mounts no route (the router uses Pattern), owns no table and
// writes no migration.
package spaces
