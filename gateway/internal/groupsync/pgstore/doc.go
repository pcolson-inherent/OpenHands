// Package pgstore implements groupsync.Store on PostgreSQL using the schema of
// migration 0011_group_sync (on top of 0001_identity_tenancy and 0002_groups).
//
// # Schema
//
// Synchronized memberships are stored in a dedicated synced_memberships table
// keyed by (tenant_id, user_id), so the manual memberships table, its primary
// key and its trigger invariants from 0001 are not modified. A manual and a
// synchronized row can therefore coexist for the same user and tenant. The
// schema refuses synchronized owner roles and any synchronized row targeting a
// missing or personal tenant.
//
// # Effective memberships view
//
// Migration 0011 defines the effective_memberships view for access consumers.
// It exposes exactly (tenant_id, user_id, role) with at most one row per
// (tenant_id, user_id). It combines manual memberships (persistent) with
// non-expired synchronized memberships on group tenants and keeps the strongest
// role (owner > admin > member > reader). Synchronized rows expire strictly
// when expires_at <= now(); expired or otherwise malformed synchronized rows
// are ignored, synchronized owner rows can never be written and are filtered
// defensively, and synchronization is never effective on a personal tenant.
//
// Consumers making access decisions should read effective_memberships rather
// than joining memberships and synced_memberships themselves. Consumers that
// need the membership source or synchronized expiry (for example the groupsync
// store itself) read the underlying tables through Store/Tx.
//
// The replacement needs SELECT, INSERT and DELETE on synced_memberships.
// The account lock requires SELECT on users.id and UPDATE on at least one
// users column. The managed gateway also requires UPDATE on tenants.lock_version.
//
// # Transactions and concurrency
//
// InTx runs at READ COMMITTED. ReplaceSyncedMemberships validates every grant
// and target before changing rows, then locks the user row with SELECT ... FOR
// NO KEY UPDATE to serialize concurrent replacements for the same account; manual
// rows are never touched. A failed callback or cancellation rolls back every
// write. Serialization failures and deadlocks (SQLSTATE 40001, 40P01) are
// reported as groupsync.ErrRetry with the driver cause reachable via
// errors.Unwrap; other storage failures are returned to the engine, which
// collapses them to groupsync.ErrUnavailable.
//
// ExpiresAt values are written in UTC truncated to PostgreSQL microsecond
// precision, matching the value read back by ListMemberships.
//
// # Tests
//
// The tests start a throwaway PostgreSQL container (default image
// postgres:18-alpine, override with POSTGRES_IMAGE) on 127.0.0.1 with a random
// name, password and port, no volume and a tmpfs data directory, apply
// 0001_identity_tenancy, 0002_groups and 0011_group_sync to a fresh database
// per test, run the groupsynctest contract, and remove the container at the
// end. Without Docker the tests skip; set GROUPSYNC_PG_REQUIRED=1 (CI) to fail
// instead.
package pgstore
