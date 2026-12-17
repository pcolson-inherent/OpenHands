\set ON_ERROR_STOP on

CREATE FUNCTION pg_temp.assert_raises(p_sql text, p_expected_state text, p_label text)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
  v_caught boolean := false;
  v_state text;
  v_message text;
BEGIN
  BEGIN
    EXECUTE p_sql;
    SET CONSTRAINTS ALL IMMEDIATE;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS
      v_state = RETURNED_SQLSTATE,
      v_message = MESSAGE_TEXT;
    IF v_state IS DISTINCT FROM p_expected_state THEN
      RAISE EXCEPTION 'expected SQLSTATE % for %, got %: %',
        p_expected_state, p_label, v_state, v_message;
    END IF;
    v_caught := true;
  END;

  SET CONSTRAINTS ALL DEFERRED;

  IF NOT v_caught THEN
    RAISE EXCEPTION 'expected SQLSTATE % for %, but statement succeeded',
      p_expected_state, p_label;
  END IF;
END;
$$;

-- Schema contract: UUID primary identifiers and no local conversation storage.
DO $$
DECLARE
  v_type text;
BEGIN
  IF to_regclass('public.users') IS NULL
     OR to_regclass('public.external_references') IS NULL
     OR to_regclass('public.tenants') IS NULL
     OR to_regclass('public.memberships') IS NULL THEN
    RAISE EXCEPTION 'expected users, external_references, tenants and memberships tables';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM pg_tables
    WHERE schemaname = current_schema()
      AND tablename ILIKE '%conversation%'
  ) THEN
    RAISE EXCEPTION 'conversations must remain in kagent, not in gateway PostgreSQL';
  END IF;

  SELECT data_type
    INTO v_type
  FROM information_schema.columns
  WHERE table_schema = current_schema()
    AND table_name = 'users'
    AND column_name = 'id';
  IF v_type IS DISTINCT FROM 'uuid' THEN
    RAISE EXCEPTION 'users.id must be uuid, got %', v_type;
  END IF;

  SELECT data_type
    INTO v_type
  FROM information_schema.columns
  WHERE table_schema = current_schema()
    AND table_name = 'tenants'
    AND column_name = 'id';
  IF v_type IS DISTINCT FROM 'uuid' THEN
    RAISE EXCEPTION 'tenants.id must be uuid, got %', v_type;
  END IF;

  SELECT data_type
    INTO v_type
  FROM information_schema.columns
  WHERE table_schema = current_schema()
    AND table_name = 'external_references'
    AND column_name = 'user_id';
  IF v_type IS DISTINCT FROM 'uuid' THEN
    RAISE EXCEPTION 'external_references.user_id must be uuid, got %', v_type;
  END IF;

  SELECT data_type
    INTO v_type
  FROM information_schema.columns
  WHERE table_schema = current_schema()
    AND table_name = 'memberships'
    AND column_name = 'tenant_id';
  IF v_type IS DISTINCT FROM 'uuid' THEN
    RAISE EXCEPTION 'memberships.tenant_id must be uuid, got %', v_type;
  END IF;

  SELECT data_type
    INTO v_type
  FROM information_schema.columns
  WHERE table_schema = current_schema()
    AND table_name = 'memberships'
    AND column_name = 'user_id';
  IF v_type IS DISTINCT FROM 'uuid' THEN
    RAISE EXCEPTION 'memberships.user_id must be uuid, got %', v_type;
  END IF;
END;
$$;

-- Two issuers using the same subject create two distinct accounts.
BEGIN;
INSERT INTO users (id) VALUES
  ('00000000-0000-4000-8000-000000000001'),
  ('00000000-0000-4000-8000-000000000002'),
  ('00000000-0000-4000-8000-000000000003'),
  ('00000000-0000-4000-8000-000000000004');
INSERT INTO external_references (user_id, issuer, subject) VALUES
  ('00000000-0000-4000-8000-000000000001', 'https://idp-a.example.test', 'subject-shared'),
  ('00000000-0000-4000-8000-000000000002', 'https://idp-b.example.test', 'subject-shared'),
  ('00000000-0000-4000-8000-000000000003', 'https://idp-a.example.test', 'subject-c'),
  ('00000000-0000-4000-8000-000000000004', 'https://idp-b.example.test', 'subject-d');
COMMIT;

DO $$
DECLARE
  v_references integer;
  v_accounts integer;
BEGIN
  SELECT count(*), count(DISTINCT user_id)
    INTO v_references, v_accounts
  FROM external_references
  WHERE subject = 'subject-shared';

  IF v_references <> 2 OR v_accounts <> 2 THEN
    RAISE EXCEPTION 'same subject from two issuers must produce two accounts (refs=%, accounts=%)',
      v_references, v_accounts;
  END IF;
END;
$$;

-- One personal tenant per account, each with exactly one owner membership.
BEGIN;
INSERT INTO tenants (id, kind, personal_owner_user_id) VALUES
  ('00000000-0000-4000-8000-000000000011', 'personal', '00000000-0000-4000-8000-000000000001'),
  ('00000000-0000-4000-8000-000000000012', 'personal', '00000000-0000-4000-8000-000000000002');
INSERT INTO memberships (tenant_id, user_id, role) VALUES
  ('00000000-0000-4000-8000-000000000011', '00000000-0000-4000-8000-000000000001', 'owner'),
  ('00000000-0000-4000-8000-000000000012', '00000000-0000-4000-8000-000000000002', 'owner');
COMMIT;

DO $$
BEGIN
  IF (SELECT count(*) FROM tenants WHERE kind = 'personal') <> 2 THEN
    RAISE EXCEPTION 'expected two personal tenants';
  END IF;
END;
$$;

SELECT pg_temp.assert_raises(
  $$INSERT INTO tenants (id, kind, personal_owner_user_id)
    VALUES ('00000000-0000-4000-8000-000000000014', 'personal', '00000000-0000-4000-8000-000000000001')$$,
  '23505',
  'second personal tenant for the same account'
);

SELECT pg_temp.assert_raises(
  $$INSERT INTO tenants (id, kind, personal_owner_user_id)
    VALUES ('00000000-0000-4000-8000-000000000015', 'personal', '00000000-0000-4000-8000-000000000003')$$,
  '23514',
  'personal tenant without owner membership'
);

SELECT pg_temp.assert_raises(
  $$INSERT INTO tenants (id, kind)
    VALUES ('00000000-0000-4000-8000-000000000016', 'group')$$,
  '23514',
  'group tenant without owner membership'
);

SELECT pg_temp.assert_raises(
  $$INSERT INTO tenants (id, kind)
    VALUES ('00000000-0000-4000-8000-000000000017', 'team')$$,
  '23514',
  'invalid tenant kind'
);

SELECT pg_temp.assert_raises(
  $$INSERT INTO tenants (id, kind, personal_owner_user_id)
    VALUES ('00000000-0000-4000-8000-000000000018', 'personal', NULL)$$,
  '23514',
  'personal tenant without owner'
);

SELECT pg_temp.assert_raises(
  $$INSERT INTO tenants (id, kind, personal_owner_user_id)
    VALUES ('00000000-0000-4000-8000-000000000019', 'group', '00000000-0000-4000-8000-000000000001')$$,
  '23514',
  'group tenant carrying a personal owner'
);

-- Personal tenants reject every membership except their owner with role owner.
SELECT pg_temp.assert_raises(
  $$INSERT INTO memberships (tenant_id, user_id, role)
    VALUES ('00000000-0000-4000-8000-000000000011', '00000000-0000-4000-8000-000000000002', 'owner')$$,
  '23514',
  'another account joining a personal tenant'
);

SELECT pg_temp.assert_raises(
  $$UPDATE memberships
    SET role = 'admin'
    WHERE tenant_id = '00000000-0000-4000-8000-000000000011'
      AND user_id = '00000000-0000-4000-8000-000000000001'$$,
  '23514',
  'personal tenant owner demoted'
);

SELECT pg_temp.assert_raises(
  $$UPDATE tenants
    SET kind = 'group', personal_owner_user_id = NULL
    WHERE id = '00000000-0000-4000-8000-000000000011'$$,
  '23514',
  'personal tenant type changed'
);

SELECT pg_temp.assert_raises(
  $$UPDATE memberships
    SET user_id = '00000000-0000-4000-8000-000000000003'
    WHERE tenant_id = '00000000-0000-4000-8000-000000000011'
      AND user_id = '00000000-0000-4000-8000-000000000001'$$,
  '23514',
  'membership identity changed'
);

-- A group supports owner, admin, member and reader roles.
BEGIN;
INSERT INTO tenants (id, kind) VALUES
  ('00000000-0000-4000-8000-000000000013', 'group');
INSERT INTO memberships (tenant_id, user_id, role) VALUES
  ('00000000-0000-4000-8000-000000000013', '00000000-0000-4000-8000-000000000001', 'owner'),
  ('00000000-0000-4000-8000-000000000013', '00000000-0000-4000-8000-000000000002', 'admin'),
  ('00000000-0000-4000-8000-000000000013', '00000000-0000-4000-8000-000000000003', 'member'),
  ('00000000-0000-4000-8000-000000000013', '00000000-0000-4000-8000-000000000004', 'reader');
COMMIT;

DO $$
BEGIN
  IF (SELECT count(*) FROM memberships
      WHERE tenant_id = '00000000-0000-4000-8000-000000000013') <> 4 THEN
    RAISE EXCEPTION 'expected four group memberships';
  END IF;
END;
$$;

SELECT pg_temp.assert_raises(
  $$UPDATE memberships
    SET role = 'superadmin'
    WHERE tenant_id = '00000000-0000-4000-8000-000000000013'
      AND user_id = '00000000-0000-4000-8000-000000000004'$$,
  '23514',
  'invalid membership role'
);

SELECT pg_temp.assert_raises(
  $$INSERT INTO memberships (tenant_id, user_id, role)
    VALUES ('00000000-0000-4000-8000-000000000013', '00000000-0000-4000-8000-000000000001', 'owner')$$,
  '23505',
  'duplicate membership'
);

SELECT pg_temp.assert_raises(
  $$DELETE FROM memberships
    WHERE tenant_id = '00000000-0000-4000-8000-000000000013'
      AND user_id = '00000000-0000-4000-8000-000000000001'$$,
  '23514',
  'deleting the last group owner'
);

SELECT pg_temp.assert_raises(
  $$UPDATE memberships
    SET role = 'admin'
    WHERE tenant_id = '00000000-0000-4000-8000-000000000013'
      AND user_id = '00000000-0000-4000-8000-000000000001'$$,
  '23514',
  'demoting the last group owner'
);

-- Ownership transfer is valid once another owner exists.
BEGIN;
UPDATE memberships
  SET role = 'owner'
  WHERE tenant_id = '00000000-0000-4000-8000-000000000013'
    AND user_id = '00000000-0000-4000-8000-000000000002';
DELETE FROM memberships
  WHERE tenant_id = '00000000-0000-4000-8000-000000000013'
    AND user_id = '00000000-0000-4000-8000-000000000001';
COMMIT;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM memberships
    WHERE tenant_id = '00000000-0000-4000-8000-000000000013'
      AND user_id = '00000000-0000-4000-8000-000000000002'
      AND role = 'owner'
  ) THEN
    RAISE EXCEPTION 'expected transferred group ownership';
  END IF;
END;
$$;

-- External references are unique per account and per (issuer, subject).
SELECT pg_temp.assert_raises(
  $$WITH new_user AS (
      INSERT INTO users (id)
      VALUES ('00000000-0000-4000-8000-000000000021')
      RETURNING id
    )
    INSERT INTO external_references (user_id, issuer, subject)
    SELECT id, 'https://idp-a.example.test', 'subject-shared' FROM new_user$$,
  '23505',
  'duplicate issuer and subject'
);

SELECT pg_temp.assert_raises(
  $$INSERT INTO external_references (user_id, issuer, subject)
    VALUES ('00000000-0000-4000-8000-000000000003', 'https://idp-a.example.test', 'subject-other')$$,
  '23505',
  'second external reference for the same account'
);

SELECT pg_temp.assert_raises(
  $$WITH new_user AS (
      INSERT INTO users (id)
      VALUES ('00000000-0000-4000-8000-000000000022')
      RETURNING id
    )
    INSERT INTO external_references (user_id, issuer, subject)
    SELECT id, '   ', 'subject-e' FROM new_user$$,
  '23514',
  'blank issuer'
);

SELECT pg_temp.assert_raises(
  $$WITH new_user AS (
      INSERT INTO users (id)
      VALUES ('00000000-0000-4000-8000-000000000023')
      RETURNING id
    )
    INSERT INTO external_references (user_id, issuer, subject)
    SELECT id, 'https://idp-a.example.test', '   ' FROM new_user$$,
  '23514',
  'blank subject'
);

SELECT pg_temp.assert_raises(
  $$INSERT INTO users (id)
    VALUES ('00000000-0000-4000-8000-000000000024')$$,
  '23514',
  'account without external reference'
);

SELECT pg_temp.assert_raises(
  $$DELETE FROM external_references
    WHERE user_id = '00000000-0000-4000-8000-000000000003'$$,
  '23514',
  'removing an account external reference'
);

-- Cascade deletes must preserve the group owner invariant.
BEGIN;
INSERT INTO users (id) VALUES
  ('00000000-0000-4000-8000-000000000031'),
  ('00000000-0000-4000-8000-000000000032');
INSERT INTO external_references (user_id, issuer, subject) VALUES
  ('00000000-0000-4000-8000-000000000031', 'https://idp-a.example.test', 'subject-cascade-1'),
  ('00000000-0000-4000-8000-000000000032', 'https://idp-a.example.test', 'subject-cascade-2');
INSERT INTO tenants (id, kind) VALUES
  ('00000000-0000-4000-8000-000000000031', 'group');
INSERT INTO memberships (tenant_id, user_id, role) VALUES
  ('00000000-0000-4000-8000-000000000031', '00000000-0000-4000-8000-000000000031', 'owner'),
  ('00000000-0000-4000-8000-000000000031', '00000000-0000-4000-8000-000000000032', 'owner');
COMMIT;

DELETE FROM users WHERE id = '00000000-0000-4000-8000-000000000031';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM users WHERE id = '00000000-0000-4000-8000-000000000031')
     OR EXISTS (
       SELECT 1 FROM memberships
       WHERE tenant_id = '00000000-0000-4000-8000-000000000031'
         AND user_id = '00000000-0000-4000-8000-000000000031'
     )
     OR NOT EXISTS (
       SELECT 1 FROM memberships
       WHERE tenant_id = '00000000-0000-4000-8000-000000000031'
         AND user_id = '00000000-0000-4000-8000-000000000032'
         AND role = 'owner'
     ) THEN
    RAISE EXCEPTION 'cascade delete of a non-last owner must keep the remaining owner';
  END IF;
END;
$$;

SELECT pg_temp.assert_raises(
  $$DELETE FROM users WHERE id = '00000000-0000-4000-8000-000000000032'$$,
  '23514',
  'deleting the last group owner through account cascade'
);

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM users WHERE id = '00000000-0000-4000-8000-000000000032')
     OR NOT EXISTS (
       SELECT 1 FROM memberships
       WHERE tenant_id = '00000000-0000-4000-8000-000000000031'
         AND user_id = '00000000-0000-4000-8000-000000000032'
         AND role = 'owner'
     ) THEN
    RAISE EXCEPTION 'failed cascade delete must roll back the account and membership';
  END IF;
END;
$$;

DELETE FROM tenants WHERE id = '00000000-0000-4000-8000-000000000031';

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-4000-8000-000000000031')
     OR EXISTS (
       SELECT 1 FROM memberships
       WHERE tenant_id = '00000000-0000-4000-8000-000000000031'
     ) THEN
    RAISE EXCEPTION 'tenant cascade delete must remove tenant and memberships';
  END IF;
END;
$$;

SELECT 'PASS: identity, tenancy and membership invariants';
