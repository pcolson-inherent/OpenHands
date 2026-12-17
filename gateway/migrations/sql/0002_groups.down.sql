BEGIN;

ALTER TABLE tenants
    DROP CONSTRAINT IF EXISTS tenants_nonzero_id,
    DROP CONSTRAINT IF EXISTS tenants_name_kind_check,
    DROP CONSTRAINT IF EXISTS tenants_personal_not_archived_check;

ALTER TABLE tenants
    DROP COLUMN IF EXISTS archived_at,
    DROP COLUMN IF EXISTS updated_at,
    DROP COLUMN IF EXISTS name;

COMMIT;
