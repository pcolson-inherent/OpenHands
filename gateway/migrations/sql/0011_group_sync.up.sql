-- 0011_group_sync: synchronized memberships derived from verified OIDC groups
-- (#11 / T05).
--
-- Synchronized rows live in their own table so the manual memberships table
-- and its (tenant_id, user_id) primary key and trigger invariants from 0001
-- stay untouched. A user can therefore hold a manual membership and a
-- synchronized membership in the same group tenant at the same time.
--
-- Synchronization never grants owner, never targets a personal tenant and
-- always carries a strict expiry. The effective_memberships view exposes one
-- row per (tenant_id, user_id, role) with the strongest active role for access
-- consumers.
BEGIN;

CREATE TABLE synced_memberships (
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role text NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id),
    CONSTRAINT synced_memberships_role_check
        CHECK (role IN ('admin', 'member', 'reader')),
    CONSTRAINT synced_memberships_tenant_id_fkey
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    CONSTRAINT synced_memberships_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

COMMENT ON TABLE synced_memberships IS
    'Synchronized memberships derived from verified OIDC groups. Separate from manual memberships; never owner and never targeting a personal tenant.';
COMMENT ON COLUMN synced_memberships.expires_at IS
    'Strict expiry: the synchronized membership is inactive at expires_at and after.';

CREATE INDEX synced_memberships_user_id_idx ON synced_memberships (user_id);
CREATE INDEX synced_memberships_expires_at_idx ON synced_memberships (expires_at);

CREATE FUNCTION enforce_synced_membership_group_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_kind text;
BEGIN
    -- Use the same tenant lock as manual mutations. Group readers hold
    -- FOR SHARE until they finish their authorization and catalog read.
    IF TG_OP = 'DELETE' THEN
        PERFORM id FROM tenants WHERE id = OLD.tenant_id FOR NO KEY UPDATE;
        RETURN OLD;
    END IF;
    IF TG_OP = 'UPDATE' AND (OLD.tenant_id, OLD.user_id) IS DISTINCT FROM (NEW.tenant_id, NEW.user_id) THEN
        RAISE EXCEPTION 'immutable synchronized membership key' USING ERRCODE = '23514';
    END IF;

    SELECT kind INTO v_kind
    FROM tenants
    WHERE id = NEW.tenant_id FOR NO KEY UPDATE;

    IF NOT FOUND OR v_kind <> 'group' THEN
        RAISE EXCEPTION 'synced memberships only target group tenants'
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER synced_memberships_group_only
    BEFORE INSERT OR UPDATE OR DELETE ON synced_memberships
    FOR EACH ROW EXECUTE FUNCTION enforce_synced_membership_group_only();

-- Effective memberships for access decisions: exactly (tenant_id, user_id,
-- role), at most one row per (tenant_id, user_id), strongest role wins.
-- Manual rows never expire; synchronized rows are considered only on group
-- tenants, only for sync roles (never owner) and only while expires_at > statement_timestamp()
-- (strict boundary). Expired synchronized rows are ignored, so a manual row in
-- the same tenant remains effective.
CREATE VIEW effective_memberships AS
SELECT DISTINCT ON (tenant_id, user_id)
       tenant_id,
       user_id,
       role
FROM (
    SELECT m.tenant_id,
           m.user_id,
           m.role,
           CASE m.role
               WHEN 'owner' THEN 4
               WHEN 'admin' THEN 3
               WHEN 'member' THEN 2
               WHEN 'reader' THEN 1
               ELSE 0
           END AS role_rank
    FROM memberships m
    UNION ALL
    SELECT s.tenant_id,
           s.user_id,
           s.role,
           CASE s.role
               WHEN 'admin' THEN 3
               WHEN 'member' THEN 2
               WHEN 'reader' THEN 1
               ELSE 0
           END AS role_rank
    FROM synced_memberships s
    JOIN tenants t ON t.id = s.tenant_id
    WHERE t.kind = 'group'
      AND s.role IN ('admin', 'member', 'reader')
      AND s.expires_at > statement_timestamp()
) AS candidates
WHERE role_rank > 0
ORDER BY tenant_id, user_id, role_rank DESC;

COMMENT ON VIEW effective_memberships IS
    'Effective memberships for access consumers: exactly (tenant_id, user_id, role), at most one row per (tenant_id, user_id). Combines manual memberships with non-expired synchronized memberships on group tenants, takes the strongest role (owner > admin > member > reader), ignores expired synchronized rows and never returns a synchronized owner. Read synced_memberships or memberships when the membership source or expiry is required.';
COMMENT ON COLUMN effective_memberships.tenant_id IS
    'Tenant whose effective membership this row describes.';
COMMENT ON COLUMN effective_memberships.user_id IS
    'Gateway account whose effective membership this row describes.';
COMMENT ON COLUMN effective_memberships.role IS
    'Strongest active role for the (tenant_id, user_id) pair: owner, admin, member or reader.';

COMMIT;
