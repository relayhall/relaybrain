-- Fixture provisioner executes after roles.sql, before any further function creation.
-- Global revoke is necessary: per-schema revoke cannot remove global built-in defaults.
ALTER DEFAULT PRIVILEGES FOR ROLE CURRENT_USER REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE fixture_capability_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
-- Existing functions already receive explicit PUBLIC revokes in fixed migrations.
-- This changes only future objects for these two creation identities; no claim for
-- arbitrary other owners. Verify by creating/dropping disposable canary functions.
