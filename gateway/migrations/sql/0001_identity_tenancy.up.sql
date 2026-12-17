BEGIN;

CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    created_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE users IS
    'Gateway account. A user has exactly one external identity reference; mutable profile data such as email is not an identity key.';

CREATE TABLE external_references (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL,
    issuer text NOT NULL,
    subject text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT external_references_user_id_key UNIQUE (user_id),
    CONSTRAINT external_references_issuer_subject_key UNIQUE (issuer, subject),
    CONSTRAINT external_references_issuer_not_blank CHECK (char_length(btrim(issuer)) > 0),
    CONSTRAINT external_references_subject_not_blank CHECK (char_length(btrim(subject)) > 0),
    CONSTRAINT external_references_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

COMMENT ON TABLE external_references IS
    'External OIDC identity reference for an account. The pair (issuer, subject) is unique, so the same subject from two issuers yields two accounts.';

CREATE TABLE tenants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL,
    personal_owner_user_id uuid,
    lock_version bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT tenants_kind_check CHECK (kind IN ('personal', 'group')),
    CONSTRAINT tenants_personal_owner_check CHECK (
        (kind = 'personal' AND personal_owner_user_id IS NOT NULL)
        OR (kind = 'group' AND personal_owner_user_id IS NULL)
    ),
    CONSTRAINT tenants_personal_owner_user_id_fkey
        FOREIGN KEY (personal_owner_user_id) REFERENCES users (id) ON DELETE RESTRICT
);

COMMENT ON COLUMN tenants.lock_version IS
    'Serialization token advanced while enforcing membership invariants. Concurrent owner removals conflict on this row instead of passing with disjoint snapshots (write skew).';

-- At most one personal tenant per account. Group tenants have no personal owner.
CREATE UNIQUE INDEX tenants_one_personal_per_owner
    ON tenants (personal_owner_user_id)
    WHERE kind = 'personal';

CREATE TABLE memberships (
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id),
    CONSTRAINT memberships_role_check
        CHECK (role IN ('owner', 'admin', 'member', 'reader')),
    CONSTRAINT memberships_tenant_id_fkey
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    CONSTRAINT memberships_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX memberships_user_id_idx ON memberships (user_id);

-- Every account must have exactly one external reference at transaction commit.
CREATE FUNCTION enforce_user_external_reference()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_user_ids uuid[];
    v_user_id uuid;
BEGIN
    IF TG_TABLE_NAME = 'users' THEN
        v_user_ids := ARRAY[NEW.id];
    ELSIF TG_OP = 'DELETE' THEN
        v_user_ids := ARRAY[OLD.user_id];
    ELSIF TG_OP = 'UPDATE' AND OLD.user_id IS DISTINCT FROM NEW.user_id THEN
        v_user_ids := ARRAY[OLD.user_id, NEW.user_id];
    ELSE
        v_user_ids := ARRAY[NEW.user_id];
    END IF;

    FOREACH v_user_id IN ARRAY v_user_ids LOOP
        IF EXISTS (SELECT 1 FROM users WHERE id = v_user_id)
           AND NOT EXISTS (
               SELECT 1 FROM external_references WHERE user_id = v_user_id
           ) THEN
            RAISE EXCEPTION 'user % must have exactly one external reference', v_user_id
                USING ERRCODE = '23514';
        END IF;
    END LOOP;

    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER users_external_reference_invariant
    AFTER INSERT OR UPDATE ON users
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION enforce_user_external_reference();

CREATE CONSTRAINT TRIGGER external_references_user_invariant
    AFTER INSERT OR UPDATE OR DELETE ON external_references
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION enforce_user_external_reference();

-- A personal tenant has exactly one membership: its owner with role owner.
-- A group tenant has at least one owner membership.
CREATE FUNCTION enforce_tenant_membership_invariants()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_tenant_id uuid;
    v_kind text;
    v_personal_owner uuid;
    v_member_count integer;
    v_valid_owner_count integer;
    v_owner_count integer;
BEGIN
    IF TG_TABLE_NAME = 'tenants' THEN
        v_tenant_id := NEW.id;
    ELSIF TG_OP = 'DELETE' THEN
        v_tenant_id := OLD.tenant_id;
    ELSE
        v_tenant_id := NEW.tenant_id;
    END IF;

    SELECT kind, personal_owner_user_id
      INTO v_kind, v_personal_owner
    FROM tenants
    WHERE id = v_tenant_id;

    IF NOT FOUND THEN
        RETURN NULL;
    END IF;

    -- Serialize concurrent ownership changes per group tenant. The row update
    -- is a real write, so a concurrent transaction under REPEATABLE READ gets
    -- a serialization failure (40001) instead of validating against its stale
    -- snapshot; READ COMMITTED waits for the winner and then rechecks the new
    -- committed state. Atomic transfer inside one transaction is unaffected.
    IF TG_TABLE_NAME = 'memberships' AND v_kind = 'group' THEN
        UPDATE tenants
           SET lock_version = lock_version + 1
         WHERE id = v_tenant_id;
    END IF;

    IF v_kind = 'personal' THEN
        SELECT count(*),
               count(*) FILTER (WHERE user_id = v_personal_owner AND role = 'owner')
          INTO v_member_count, v_valid_owner_count
        FROM memberships
        WHERE tenant_id = v_tenant_id;

        IF v_member_count <> 1 OR v_valid_owner_count <> 1 THEN
            RAISE EXCEPTION
                'personal tenant % must have exactly one membership owned by its owner',
                v_tenant_id
                USING ERRCODE = '23514';
        END IF;
    ELSE
        SELECT count(*) FILTER (WHERE role = 'owner')
          INTO v_owner_count
        FROM memberships
        WHERE tenant_id = v_tenant_id;

        IF v_owner_count < 1 THEN
            RAISE EXCEPTION 'group tenant % must have at least one owner', v_tenant_id
                USING ERRCODE = '23514';
        END IF;
    END IF;

    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER tenants_membership_invariant
    AFTER INSERT OR UPDATE ON tenants
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION enforce_tenant_membership_invariants();

CREATE CONSTRAINT TRIGGER memberships_membership_invariant
    AFTER INSERT OR UPDATE OR DELETE ON memberships
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION enforce_tenant_membership_invariants();

CREATE FUNCTION enforce_membership_rules()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_kind text;
    v_personal_owner uuid;
BEGIN
    IF TG_OP = 'UPDATE'
       AND (NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
            OR NEW.user_id IS DISTINCT FROM OLD.user_id) THEN
        RAISE EXCEPTION 'membership tenant_id and user_id are immutable'
            USING ERRCODE = '23514';
    END IF;

    SELECT kind, personal_owner_user_id
      INTO v_kind, v_personal_owner
    FROM tenants
    WHERE id = NEW.tenant_id;

    IF FOUND AND v_kind = 'personal'
       AND (NEW.user_id IS DISTINCT FROM v_personal_owner OR NEW.role <> 'owner') THEN
        RAISE EXCEPTION
            'personal tenant % only allows its owner with role owner',
            NEW.tenant_id
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER memberships_rules
    BEFORE INSERT OR UPDATE ON memberships
    FOR EACH ROW EXECUTE FUNCTION enforce_membership_rules();

CREATE FUNCTION enforce_tenant_immutability()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id THEN
        RAISE EXCEPTION 'tenant id is immutable' USING ERRCODE = '23514';
    END IF;

    IF NEW.kind IS DISTINCT FROM OLD.kind
       OR NEW.personal_owner_user_id IS DISTINCT FROM OLD.personal_owner_user_id THEN
        RAISE EXCEPTION 'tenant kind and personal owner are immutable' USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER tenants_immutable_fields
    BEFORE UPDATE ON tenants
    FOR EACH ROW EXECUTE FUNCTION enforce_tenant_immutability();

COMMIT;
