-- Rollback of 0027_audit. It drops the journal with its rows: the events are
-- gone. Keep a copy first if they must be kept.
BEGIN;

DROP TABLE IF EXISTS audit_events;

DROP FUNCTION IF EXISTS audit_purge_before(timestamptz);
DROP FUNCTION IF EXISTS audit_events_guard();

COMMIT;
