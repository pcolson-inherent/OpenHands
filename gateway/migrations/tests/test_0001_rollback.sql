\set ON_ERROR_STOP on

DO $$
DECLARE
  v_tables text;
  v_functions integer;
  v_triggers integer;
BEGIN
  SELECT string_agg(tablename, ', ' ORDER BY tablename)
    INTO v_tables
  FROM pg_tables
  WHERE schemaname = current_schema()
    AND tablename IN ('users', 'external_references', 'tenants', 'memberships');

  IF v_tables IS NOT NULL THEN
    RAISE EXCEPTION 'rollback left tables behind: %', v_tables;
  END IF;

  SELECT count(*)
    INTO v_functions
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = current_schema()
    AND p.proname IN (
      'enforce_user_external_reference',
      'enforce_tenant_membership_invariants',
      'enforce_membership_rules',
      'enforce_tenant_immutability'
    );

  IF v_functions <> 0 THEN
    RAISE EXCEPTION 'rollback left % migration function(s) behind', v_functions;
  END IF;

  SELECT count(*)
    INTO v_triggers
  FROM pg_trigger t
  JOIN pg_class c ON c.oid = t.tgrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = current_schema()
    AND NOT t.tgisinternal
    AND t.tgname IN (
      'users_external_reference_invariant',
      'external_references_user_invariant',
      'tenants_membership_invariant',
      'memberships_membership_invariant',
      'memberships_rules',
      'tenants_immutable_fields'
    );

  IF v_triggers <> 0 THEN
    RAISE EXCEPTION 'rollback left % migration trigger(s) behind', v_triggers;
  END IF;
END;
$$;

SELECT 'PASS: rollback removed tables, functions and triggers';
