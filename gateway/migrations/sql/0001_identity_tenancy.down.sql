BEGIN;

DROP TABLE IF EXISTS memberships;
DROP TABLE IF EXISTS tenants;
DROP TABLE IF EXISTS external_references;
DROP TABLE IF EXISTS users;

DROP FUNCTION IF EXISTS enforce_membership_rules();
DROP FUNCTION IF EXISTS enforce_tenant_immutability();
DROP FUNCTION IF EXISTS enforce_tenant_membership_invariants();
DROP FUNCTION IF EXISTS enforce_user_external_reference();

COMMIT;
