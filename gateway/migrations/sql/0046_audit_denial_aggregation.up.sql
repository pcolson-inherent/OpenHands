-- 0046_audit_denial_aggregation: bounded volume for repeated refusals in the
-- audit journal (#46, follow-up of #27 and of the review of #43).
--
-- A refused request used to write one audit_events row, so an account that
-- repeats a refusal (a script, a retry loop, a hostile client) could fill the
-- journal of a tenant, and push the traces of the other accounts out of
-- their retention. From now on the gateway writes the FIRST refusal of a
-- (tenant, account, operation, reason) in a time window as a normal, immutable
-- audit_events row, and counts the repeats of that window here.
--
-- audit_events is NOT touched: no column, no constraint, no trigger, and above
-- all not audit_purge_before(). Another migration (0028, the 30 day floor of the
-- purge) replaces the body of that function; this one neither depends on its
-- text nor rewrites it, so both can be applied in either order. The counters
-- leave with the events through an AFTER DELETE trigger on audit_events instead.
--
-- Typed data only, like 0027: UUIDs, timestamps, a bigint and two short codes
-- constrained to a strict syntax. There is no text a prompt, a token or a
-- secret could be written in.
--
-- Requires 0027_audit. 0046_audit_denial_aggregation.down.sql removes the
-- counters (the events are kept).
BEGIN;

DO $guard$
BEGIN
    IF to_regclass('public.audit_events') IS NULL THEN
        RAISE EXCEPTION '0046_audit_denial_aggregation requires 0027_audit'
            USING ERRCODE = 'undefined_table';
    END IF;
END;
$guard$;

CREATE TABLE audit_denial_windows (
    tenant_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    -- The attempted operation and the closed refusal code of the first event
    -- (the same values as audit_events.operation and .reason; the event insert
    -- that accompanies every new row enforces the closed sets).
    operation text NOT NULL,
    reason text NOT NULL,
    -- Start of the fixed window, computed by the gateway from the event time
    -- (the same for every replica): the window is part of the key, so a replica
    -- needs no coordination to agree on it.
    window_start timestamptz NOT NULL,
    -- The audit_events row of the first refusal of the window. No foreign key:
    -- the journal and this table are purged on their own, and the purge of the
    -- journal must never be blocked by a counter.
    first_event_id uuid NOT NULL,
    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    -- Refusals seen in the window, the first one included: 1 + the repeats that
    -- were not written as events.
    occurrences bigint NOT NULL,
    PRIMARY KEY (tenant_id, actor_id, operation, reason, window_start),
    CONSTRAINT audit_denial_windows_tenant_id_not_nil CHECK (tenant_id <> '00000000-0000-0000-0000-000000000000'),
    CONSTRAINT audit_denial_windows_actor_id_not_nil CHECK (actor_id <> '00000000-0000-0000-0000-000000000000'),
    CONSTRAINT audit_denial_windows_operation_syntax CHECK (operation ~ '\A[a-z][a-z_.]{0,47}\Z'),
    CONSTRAINT audit_denial_windows_reason_syntax CHECK (reason ~ '\A[a-z][a-z0-9_]{0,47}\Z'),
    CONSTRAINT audit_denial_windows_seen_order CHECK (first_seen_at >= window_start AND last_seen_at >= first_seen_at),
    CONSTRAINT audit_denial_windows_occurrences_positive CHECK (occurrences >= 1)
);

COMMENT ON TABLE audit_denial_windows IS
    'Counters of the repeated refusals folded into the first refusal of a window (audit_events.id = first_event_id). Typed columns only. Counters only grow and are removed with the events they count.';

-- The journal read and the purge join on the first event; one counter per first
-- event.
CREATE UNIQUE INDEX audit_denial_windows_first_event_idx ON audit_denial_windows (first_event_id);

-- A counter may only grow: no statement changes who or what it counts, lowers
-- it, or deletes it outside the retention purge. Like the journal guard this
-- stops mistakes and ad hoc statements; privileges keep the gateway role out
-- (it gets SELECT, INSERT and UPDATE, never DELETE or TRUNCATE).
CREATE FUNCTION audit_denial_windows_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant_id = OLD.tenant_id
           AND NEW.actor_id = OLD.actor_id
           AND NEW.operation = OLD.operation
           AND NEW.reason = OLD.reason
           AND NEW.window_start = OLD.window_start
           AND NEW.first_event_id = OLD.first_event_id
           AND NEW.first_seen_at = OLD.first_seen_at
           AND NEW.occurrences >= OLD.occurrences
           AND NEW.last_seen_at >= OLD.last_seen_at THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'audit_denial_windows only counts up (UPDATE refused)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'DELETE' AND coalesce(current_setting('audit.purge', true), '') = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_denial_windows is purged with the audit journal only (% refused)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER audit_denial_windows_guard_row
    BEFORE UPDATE OR DELETE ON audit_denial_windows
    FOR EACH ROW EXECUTE FUNCTION audit_denial_windows_guard();

CREATE TRIGGER audit_denial_windows_no_truncate
    BEFORE TRUNCATE ON audit_denial_windows
    FOR EACH STATEMENT EXECUTE FUNCTION audit_denial_windows_guard();

-- The retention purge of the counters: a counter lives and dies with the first
-- event it counts. It runs after the statement that removes expired events
-- inside audit_purge_before(), and only then (that function sets the
-- transaction local flag 'audit.purge' for its DELETE). It removes the counters
-- whose first event that very statement deleted, whatever the cutoff was, so
-- it neither needs nor reads the text of audit_purge_before() and keeps working
-- when another migration replaces its body.
--
-- The repeats a counter holds are dated by the window of their first event, not
-- one by one: they leave with it, at most one window (one hour by default)
-- before their own age reaches the cutoff.
CREATE FUNCTION audit_denial_windows_purge()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF coalesce(current_setting('audit.purge', true), '') = 'on' THEN
        DELETE FROM public.audit_denial_windows w
        USING purged_events p
        WHERE w.first_event_id = p.id AND w.tenant_id = p.tenant_id;
    END IF;
    RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION audit_denial_windows_purge() FROM PUBLIC;

CREATE TRIGGER audit_events_purge_denial_windows
    AFTER DELETE ON audit_events
    REFERENCING OLD TABLE AS purged_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_denial_windows_purge();

COMMIT;
