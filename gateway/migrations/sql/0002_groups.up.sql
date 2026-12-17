BEGIN;

-- Validate legacy identifiers before backfill. Never silently re-key existing links.
ALTER TABLE tenants ADD CONSTRAINT tenants_nonzero_id
    CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid);

ALTER TABLE tenants
    ADD COLUMN name text,
    ADD COLUMN updated_at timestamptz,
    ADD COLUMN archived_at timestamptz;

-- Existing group tenants predate the name column: give them a deterministic,
-- non-blank display name derived from their stable UUID. Existing personal
-- tenants are not groups and must keep group-only metadata empty. Backfill
-- updated_at from created_at for every row.
--
-- Check ownership during backfill so no queued checks block the ALTER.
SET CONSTRAINTS tenants_membership_invariant IMMEDIATE;

UPDATE tenants
SET name = CASE
        WHEN kind = 'group' THEN 'Group ' || id::text
        ELSE NULL
    END,
    updated_at = created_at,
    archived_at = NULL;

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
