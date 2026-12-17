-- Rollback of 0011_group_sync. It removes the synchronized memberships table,
-- its trigger/function and the effective_memberships view. Manual memberships
-- and the 0001/0002 objects are untouched.
BEGIN;

DROP VIEW IF EXISTS effective_memberships;
DROP TABLE IF EXISTS synced_memberships;
DROP FUNCTION IF EXISTS enforce_synced_membership_group_only();

COMMIT;
