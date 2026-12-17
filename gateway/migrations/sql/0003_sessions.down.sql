BEGIN;

DROP TABLE IF EXISTS oidc_login_transactions;
DROP TABLE IF EXISTS web_session_keys;
DROP TABLE IF EXISTS web_sessions;

DROP FUNCTION IF EXISTS web_sessions_require_current_key();

COMMIT;
