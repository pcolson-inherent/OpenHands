BEGIN;

ALTER TABLE tenants
    ADD COLUMN name text,
    ADD COLUMN updated_at timestamptz,
    ADD COLUMN archived_at timestamptz;

-- Existing group tenants predate the name column: give them a deterministic,
-- non-blank display name derived from their stable UUID. Existing personal
-- tenants are not groups and must keep group-only metadata empty. Backfill
-- updated_at from created_at for every row.
--
-- The deferred membership invariant trigger of migration 0001 would otherwise
-- leave pending trigger events after this UPDATE, and PostgreSQL refuses to
-- alter the table later in the same transaction while events are pending. The
-- backfill keeps every column that invariant reads unchanged, and ADD COLUMN
-- holds an ACCESS EXCLUSIVE lock that blocks concurrent writers, so the trigger
-- is disabled only for the backfill and re-enabled before commit.
ALTER TABLE tenants DISABLE TRIGGER tenants_membership_invariant;

UPDATE tenants
SET name = CASE
        WHEN kind = 'group' THEN 'Group ' || id::text
        ELSE NULL
    END,
    updated_at = created_at,
    archived_at = NULL;

ALTER TABLE tenants ENABLE TRIGGER tenants_membership_invariant;

ALTER TABLE tenants
    ALTER COLUMN updated_at SET DEFAULT now(),
    ALTER COLUMN updated_at SET NOT NULL,
    ADD CONSTRAINT tenants_name_kind_check CHECK (
        (kind = 'group'
            AND name IS NOT NULL
            AND btrim(name) <> ''
            AND char_length(name) <= 100)
        OR (kind = 'personal' AND name IS NULL)
    ),
    ADD CONSTRAINT tenants_personal_not_archived_check CHECK (
        kind = 'group' OR archived_at IS NULL
    );

COMMIT;
