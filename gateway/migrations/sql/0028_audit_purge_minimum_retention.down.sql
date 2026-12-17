-- Rollback of 0028_audit_purge_minimum_retention: puts back the body of
-- audit_purge_before() as 0027_audit created it, without the 30 day floor.
-- Owner, privileges and the journal's rows are untouched. When the function is
-- gone (0027_audit already rolled back) there is nothing to restore and this
-- script does nothing: it never brings the function back.
BEGIN;

DO $restore$
BEGIN
    IF to_regprocedure('public.audit_purge_before(timestamp with time zone)') IS NULL THEN
        RAISE NOTICE 'audit_purge_before() does not exist: nothing to restore';
        RETURN;
    END IF;

    -- The body is the 0027 text, unindented, so that the restored function is
    -- identical to the one 0027 created.
    EXECUTE $fn$
CREATE OR REPLACE FUNCTION public.audit_purge_before(p_cutoff timestamptz)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_deleted bigint;
BEGIN
    PERFORM set_config('audit.purge', 'on', true);
    DELETE FROM public.audit_events WHERE occurred_at < p_cutoff;
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    PERFORM set_config('audit.purge', 'off', true);
    RETURN v_deleted;
END;
$$
$fn$;

    EXECUTE $cm$
        COMMENT ON FUNCTION public.audit_purge_before(timestamptz) IS
            'Platform retention purge. EXECUTE is revoked from PUBLIC: grant it to the platform job role only.'
    $cm$;
END;
$restore$;

COMMIT;
