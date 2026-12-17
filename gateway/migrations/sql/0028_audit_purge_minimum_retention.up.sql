-- 0028_audit_purge_minimum_retention: audit_purge_before() refuses a cutoff
-- younger than 30 days (#27, review of #43).
--
-- The gateway already bounds the retention period to 30 days or more, but the
-- function was the only door to deletion and accepted any cutoff: a role that
-- holds EXECUTE could empty the journal with one direct call. The floor now
-- lives in the function, whoever calls it.
--
-- Additive and reversible. Only the body of the function changes. It is
-- replaced in place (CREATE OR REPLACE), so its owner, SECURITY DEFINER, search
-- path and privileges (revoked from PUBLIC, EXECUTE for the platform role only)
-- stay as 0027 and the deployment left them. Nothing is granted or revoked
-- here. Requires 0027_audit. 0028_audit_purge_minimum_retention.down.sql
-- restores the 0027 body.
--
-- The floor is 720 hours, not '30 days': an interval in days follows the
-- session time zone across a daylight saving change, a count of hours does
-- not. It is measured from statement_timestamp(), the clock of the database at
-- the call: a transaction left open for hours does not loosen it, and a caller
-- that computes its cutoff as "now - 30 days" from the same clock is accepted
-- exactly on the bound. A caller whose own clock runs ahead of the database
-- is refused; the purge command reads the database clock to avoid that.
BEGIN;

DO $guard$
BEGIN
    IF to_regprocedure('public.audit_purge_before(timestamp with time zone)') IS NULL THEN
        RAISE EXCEPTION '0028_audit_purge_minimum_retention requires 0027_audit'
            USING ERRCODE = 'undefined_function';
    END IF;
END;
$guard$;

CREATE OR REPLACE FUNCTION public.audit_purge_before(p_cutoff timestamptz)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_deleted bigint;
BEGIN
    -- Nothing is deleted by an unknown, future or too recent cutoff. The test
    -- is on the youngest allowed instant, so an exact 30 day old cutoff passes
    -- and 'infinity' does not.
    IF p_cutoff IS NULL OR p_cutoff > pg_catalog.statement_timestamp() - interval '720 hours' THEN
        RAISE EXCEPTION 'audit purge refused: the cutoff must be at least 30 days old'
            USING ERRCODE = 'invalid_parameter_value',
                  HINT = 'The audit journal keeps at least 30 days of events.';
    END IF;
    PERFORM set_config('audit.purge', 'on', true);
    DELETE FROM public.audit_events WHERE occurred_at < p_cutoff;
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    PERFORM set_config('audit.purge', 'off', true);
    RETURN v_deleted;
END;
$$;

COMMENT ON FUNCTION public.audit_purge_before(timestamptz) IS
    'Platform retention purge. Refuses a cutoff younger than 30 days. EXECUTE is revoked from PUBLIC: grant it to the platform job role only.';

COMMIT;
