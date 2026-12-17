// Package groupsync reconciles verified OIDC group claims into synchronized
// tenant memberships for the managed-mode gateway (issue #11, T05).
//
// # Input
//
// VerifiedClaims carries only the exact OIDC issuer/subject pair and the group
// claim copied from a fully verified oidc.Identity (#5). Email and display
// name are absent. Claims, mappings, grants and errors never log identity data.
//
// # Mapping
//
// A MappingTable holds explicit exact-match entries keyed by (issuer, group
// id). Each entry names one group tenant and a maximum role. There are no
// wildcards, prefixes, case folding, trimming or fallback issuer. Unknown
// issuers and unknown groups grant nothing. RoleOwner is refused at
// configuration time and by storage validation: synchronization never grants
// ownership.
//
// # Reconciliation
//
// Engine.Reconcile computes the desired synchronized set from the mapped
// claims and stores it in one atomic transaction: grants absent from the new
// set are revoked, remaining grants are upserted idempotently, and manual
// memberships are never touched. Each grant expires at now + MaxValidity; a
// successful reconciliation on session renewal renews it. DefaultMaxValidity
// and MaxValidityCap are 15 minutes, so removing a group revokes its rights at
// the next reconciliation and, without renewal, they become inactive no later
// than 15 minutes after the last successful reconciliation.
//
// # Decisions and failure mode
//
// Default deny. Invalid claims fail before any write; an unknown account
// fails with ErrAccountNotFound; unknown groups produce no grant. Storage
// outages collapse to ErrUnavailable and callers must refuse the login with no
// degraded mode. Access checks must use Membership.ActiveAt or
// ResolveMembership, which ignore expired synchronized rows and synchronized
// owner rows, then pass the resulting membership to the #9 decision core.
//
// This package contains no SQL, no schema, no HTTP route and no kagent or
// local-mode fallback. Managed-mode execution remains kagent-only; local mode
// stays separate. Store is the transactional port and groupsynctest provides
// the in-memory implementation plus RunStoreContract for real adapters.
package groupsync
