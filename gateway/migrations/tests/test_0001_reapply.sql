\set ON_ERROR_STOP on

DO $$
BEGIN
  IF to_regclass('public.users') IS NULL
     OR to_regclass('public.external_references') IS NULL
     OR to_regclass('public.tenants') IS NULL
     OR to_regclass('public.memberships') IS NULL THEN
    RAISE EXCEPTION 're-applying the migration did not recreate every table';
  END IF;

  IF (SELECT count(*) FROM users) <> 0
     OR (SELECT count(*) FROM external_references) <> 0
     OR (SELECT count(*) FROM tenants) <> 0
     OR (SELECT count(*) FROM memberships) <> 0 THEN
    RAISE EXCEPTION 're-applied migration started with leftover rows';
  END IF;
END;
$$;

SELECT 'PASS: migration re-applied cleanly after rollback';
