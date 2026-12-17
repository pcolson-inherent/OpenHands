-- 0003_sessions: durable storage of the gateway web sessions (#6) and of the
-- OIDC login transactions (#5), shared by every gateway replica.
--
-- Independent of 0001 (identity) and 0002: a session names its identity by
-- (issuer, subject) text, as the OIDC provider issued it, and holds no foreign
-- key to the account tables.
--
-- Secrets: no token and no cookie value is ever stored in clear.
--   * the cookie value is never stored, only its SHA-256 digest (hex);
--   * OIDC access, refresh and ID tokens arrive AES-256-GCM sealed by the
--     session manager (sealed_tokens);
--   * the OIDC nonce, PKCE verifier, return path and binding hash of a login in
--     flight are sealed by the store before they reach the database.
BEGIN;

CREATE TABLE web_sessions (
    -- Internal, stable across cookie rotations, never sent to a browser.
    id text PRIMARY KEY,
    issuer text NOT NULL,
    subject text NOT NULL,
    email text NOT NULL DEFAULT '',
    email_verified boolean NOT NULL DEFAULT false,
    display_name text NOT NULL DEFAULT '',
    preferred_username text NOT NULL DEFAULT '',
    -- JSON arrays of strings (or null), kept as jsonb so that the store needs
    -- no driver specific array support.
    groups jsonb NOT NULL DEFAULT 'null'::jsonb,
    realm_roles jsonb NOT NULL DEFAULT 'null'::jsonb,
    provider_session_id text NOT NULL DEFAULT '',
    auth_time timestamptz,
    sealed_tokens bytea NOT NULL,
    created_at timestamptz NOT NULL,
    rotated_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    -- Absolute expiry: never moves.
    expires_at timestamptz NOT NULL,
    CONSTRAINT web_sessions_id_not_blank CHECK (char_length(btrim(id)) > 0),
    CONSTRAINT web_sessions_issuer_not_blank CHECK (char_length(btrim(issuer)) > 0),
    CONSTRAINT web_sessions_subject_not_blank CHECK (char_length(btrim(subject)) > 0),
    CONSTRAINT web_sessions_groups_shape CHECK (jsonb_typeof(groups) IN ('array', 'null')),
    CONSTRAINT web_sessions_realm_roles_shape CHECK (jsonb_typeof(realm_roles) IN ('array', 'null')),
    CONSTRAINT web_sessions_sealed_tokens_not_empty CHECK (octet_length(sealed_tokens) > 0)
);

COMMENT ON TABLE web_sessions IS
    'Server side web session. Holds the verified profile and the sealed provider tokens, never a cookie value.';
COMMENT ON COLUMN web_sessions.sealed_tokens IS
    'AES-256-GCM sealed oidc.TokenSet, bound to the session id. Opaque to the database.';

CREATE INDEX web_sessions_identity_idx ON web_sessions (issuer, subject);
CREATE INDEX web_sessions_expires_at_idx ON web_sessions (expires_at);
CREATE INDEX web_sessions_last_seen_at_idx ON web_sessions (last_seen_at);

-- The cookie digests of a session. Keeping current and previous digests in one
-- table under one primary key is what makes them unique across ALL sessions:
-- a digest is the current key of at most one session and cannot be, at the
-- same time, the previous key of another. A lookup by digest is one primary key
-- probe.
CREATE TABLE web_session_keys (
    -- SHA-256 hex digest of the cookie value.
    key text PRIMARY KEY,
    session_id text NOT NULL,
    -- 0: current key. 1: key replaced by the last rotation (grace period).
    slot smallint NOT NULL,
    -- End of the grace period: set for the previous key, null for the current.
    valid_until timestamptz,
    CONSTRAINT web_session_keys_key_not_blank CHECK (char_length(key) > 0),
    CONSTRAINT web_session_keys_slot_check CHECK (slot IN (0, 1)),
    CONSTRAINT web_session_keys_valid_until_check CHECK ((slot = 1) = (valid_until IS NOT NULL)),
    CONSTRAINT web_session_keys_session_slot_key UNIQUE (session_id, slot),
    CONSTRAINT web_session_keys_session_id_fkey
        FOREIGN KEY (session_id) REFERENCES web_sessions (id) ON DELETE CASCADE
);

COMMENT ON TABLE web_session_keys IS
    'Current and previous cookie digests of a session. A previous digest is a replay once valid_until has passed.';

-- Every session that exists at commit has a current key. Deferred, so that a
-- session and its key are inserted, and a key is rotated, in one transaction.
CREATE FUNCTION web_sessions_require_current_key()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_ids text[];
    v_id text;
BEGIN
    IF TG_TABLE_NAME = 'web_sessions' THEN
        v_ids := ARRAY[NEW.id];
    ELSIF TG_OP = 'DELETE' THEN
        v_ids := ARRAY[OLD.session_id];
    ELSE
        v_ids := ARRAY[OLD.session_id, NEW.session_id];
    END IF;

    FOREACH v_id IN ARRAY v_ids LOOP
        IF EXISTS (SELECT 1 FROM web_sessions WHERE id = v_id)
           AND NOT EXISTS (SELECT 1 FROM web_session_keys WHERE session_id = v_id AND slot = 0) THEN
            RAISE EXCEPTION 'web session % has no current key', v_id
                USING ERRCODE = 'check_violation';
        END IF;
    END LOOP;
    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER web_sessions_require_current_key
    AFTER INSERT ON web_sessions
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION web_sessions_require_current_key();

CREATE CONSTRAINT TRIGGER web_session_keys_require_current_key
    AFTER UPDATE OR DELETE ON web_session_keys
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION web_sessions_require_current_key();

-- Login transactions in flight (state, nonce, PKCE verifier), single use.
-- Everything but the lookup key and the expiry lives in the sealed blob:
-- format version byte, 12 byte nonce, AES-256-GCM ciphertext and tag.
CREATE TABLE oidc_login_transactions (
    -- SHA-256 digest of the OIDC state, never the state itself.
    key text PRIMARY KEY,
    sealed bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT oidc_login_transactions_key_not_blank CHECK (char_length(key) > 0),
    CONSTRAINT oidc_login_transactions_sealed_size CHECK (octet_length(sealed) >= 29)
);

COMMENT ON TABLE oidc_login_transactions IS
    'Pending OIDC logins. The nonce, PKCE verifier, return path and binding hash are sealed; consumption is DELETE ... RETURNING.';

CREATE INDEX oidc_login_transactions_expires_at_idx ON oidc_login_transactions (expires_at);

COMMIT;
