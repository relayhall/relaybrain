-- Provision RelayBrain PostgreSQL 16 role connection cap for K8s HA lifecycle standby (Q6).
-- Run as PostgreSQL bootstrap superuser once after 0027_pg_cutover_parity_and_audit_archive.sql + provision-cutover.sql.
BEGIN;
ALTER ROLE relaybrain_lifecycle CONNECTION LIMIT 4;
COMMIT;
