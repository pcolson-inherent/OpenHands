-- Rollback of 0046_audit_denial_aggregation. It drops the counters of the
-- repeated refusals with their rows: the events of the journal, including the
-- first refusal of every window, stay. Safe when 0027 was rolled back first
-- (the trigger went with the journal table) and when run twice.
BEGIN;

DROP TRIGGER IF EXISTS audit_events_purge_denial_windows ON audit_events;
DROP TABLE IF EXISTS audit_denial_windows;
DROP FUNCTION IF EXISTS audit_denial_windows_purge();
DROP FUNCTION IF EXISTS audit_denial_windows_guard();

COMMIT;
