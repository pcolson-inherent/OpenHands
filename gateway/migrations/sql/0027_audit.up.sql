-- 0027_audit: durable, append only journal of the access decisions and of the
-- administration events of the managed mode (#27).
--
-- Independent of 0001: the journal names accounts and tenants by their UUID and
-- holds no foreign key to them, so that an event survives the deletion of the
-- account or of the tenant it is about, until the retention period ends.
-- Reading a membership (MembershipSource) needs 0001; writing the journal does
-- not.
--
-- Typed data only. There is no message, no free map and no error text column:
-- every column is a UUID, a timestamp, or text constrained to a closed set or to
-- a strict syntax, so that a prompt, a token or a secret has nowhere to be
-- written, whichever writer inserts the row.
--
-- Deletion belongs to the platform. No statement updates a row. Rows leave the
-- table only through audit_purge_before(), a SECURITY DEFINER function whose
-- EXECUTE privilege is revoked from PUBLIC: grant it to the platform job's role
-- and grant the gateway role INSERT and SELECT only (see the package notes).
BEGIN;

CREATE TABLE audit_events (
    -- Random UUID assigned by the gateway logger.
    id uuid PRIMARY KEY,
    -- Server time at recording, written by the gateway, never defaulted here.
    occurred_at timestamptz NOT NULL,
    -- Authoritative tenant of the resource: the journal the event is readable in.
    tenant_id uuid NOT NULL,
    -- Verified gateway account (users.id), never an OIDC subject or an e-mail.
    actor_id uuid NOT NULL,
    -- Request correlation: lowercase hexadecimal and dashes.
    correlation_id text NOT NULL,
    -- What was attempted: an access action ('membership.change_role') or
    -- 'audit.read'. Syntax only, so that a new action needs no migration.
    operation text NOT NULL,
    outcome text NOT NULL,
    -- Closed code of the decision ('allowed', 'role_not_permitted', ...).
    reason text NOT NULL,
    resource_type text NOT NULL,
    resource_id uuid,
    -- Roles before and after, only for membership and ownership operations.
    previous_role text,
    new_role text,
    CONSTRAINT audit_events_tenant_id_not_nil CHECK (tenant_id <> '00000000-0000-0000-0000-000000000000'),
    CONSTRAINT audit_events_actor_id_not_nil CHECK (actor_id <> '00000000-0000-0000-0000-000000000000'),
    CONSTRAINT audit_events_correlation_id_syntax CHECK (correlation_id ~ '\A[0-9a-f-]{16,64}\Z'),
    CONSTRAINT audit_events_operation_check CHECK (operation IN (
        'tenant.view', 'tenant.rename', 'tenant.archive',
        'membership.list', 'membership.add', 'membership.change_role',
        'membership.remove', 'membership.leave', 'ownership.transfer',
        'agent.list', 'agent.use', 'session.create',
        'session.list', 'session.read', 'session.send_message',
        'session.interrupt', 'session.approve_tool', 'session.delete',
        'session.share', 'session.unshare', 'audit.read'
    )),
    CONSTRAINT audit_events_outcome_check CHECK (outcome IN ('allow', 'deny')),
    CONSTRAINT audit_events_reason_check CHECK (reason IN (
        'allowed', 'unknown_action', 'invalid_request',
        'invalid_actor', 'invalid_tenant', 'tenant_mismatch',
        'not_member', 'membership_mismatch', 'personal_tenant_private',
        'personal_tenant_unsupported', 'tenant_archived', 'role_not_permitted',
        'session_private', 'creator_only', 'invalid_share',
        'role_change_denied', 'kagent_unavailable', 'kagent_denied',
        'other', 'audit_read_forbidden', 'authorizer_unavailable'
    )),
    CONSTRAINT audit_events_outcome_reason_check CHECK ((outcome = 'allow') = (reason = 'allowed')),
    CONSTRAINT audit_events_resource_type_check
        CHECK (resource_type IN ('tenant', 'membership', 'agent', 'session', 'audit_log')),
    CONSTRAINT audit_events_previous_role_check
        CHECK (previous_role IS NULL OR previous_role IN ('owner', 'admin', 'member', 'reader')),
    CONSTRAINT audit_events_new_role_check
        CHECK (new_role IS NULL OR new_role IN ('owner', 'admin', 'member', 'reader')),
    CONSTRAINT audit_events_roles_only_on_membership_operations CHECK (
        (previous_role IS NULL AND new_role IS NULL)
        OR operation IN ('membership.add', 'membership.change_role', 'membership.remove', 'ownership.transfer')
    )
);

COMMENT ON TABLE audit_events IS
    'Append only journal of access decisions and administration events. Typed columns only: no prompt, token, secret or free text. Rows are removed only by audit_purge_before().';

-- Newest first inside one tenant, the only way the journal is read. The id
-- breaks ties on the timestamp so that a page boundary is exact.
CREATE INDEX audit_events_tenant_time_idx ON audit_events (tenant_id, occurred_at DESC, id DESC);
CREATE INDEX audit_events_tenant_actor_time_idx ON audit_events (tenant_id, actor_id, occurred_at DESC, id DESC);
-- The retention purge, platform wide.
CREATE INDEX audit_events_occurred_at_idx ON audit_events (occurred_at);

-- Rows are never updated. They are deleted only inside audit_purge_before(),
-- which sets the transaction local flag 'audit.purge' for the duration of its
-- DELETE. The flag is a guard against mistakes and ad hoc statements; privileges
-- are what keep a gateway role out (it has no DELETE and no EXECUTE).
CREATE FUNCTION audit_events_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND coalesce(current_setting('audit.purge', true), '') = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_events is append only (% refused)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER audit_events_append_only
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_guard();

CREATE TRIGGER audit_events_no_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_guard();

-- The platform purge: removes every event strictly older than the cutoff, of
-- every tenant, and returns how many. Runs with the privileges of its owner.
CREATE FUNCTION audit_purge_before(p_cutoff timestamptz)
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
$$;

REVOKE ALL ON FUNCTION audit_purge_before(timestamptz) FROM PUBLIC;

COMMENT ON FUNCTION audit_purge_before(timestamptz) IS
    'Platform retention purge. EXECUTE is revoked from PUBLIC: grant it to the platform job role only.';

COMMIT;
