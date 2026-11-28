-- PROPOSAL (default store N4), goes with 0019_governor.sql: NOT part of deployment/target-roles until the owner rules
-- the migration. IDEMPOTENT. Run as a superuser after the proposal is applied and after provision-notes.sql.
--
-- Identity map (table row -> role):
--   The Governor's native-target WRITE login (its own password file and pool)   -> relaybrain_governor (LOGIN, from
--                                                                                  provision-notes.sql)
--   The Governor's native-target READ login (read-back, stored-note read)      -> relaybrain_governor_reader (LOGIN)
-- Two logins, two credentials (RB-11: the write credential is never the read credential). The write login gains only
-- its state tables: proposals (insert, read, the status columns), the replay set (insert, read, delete of expired
-- rows), the ledger through append_event, and store_compartment(). The read login holds EXECUTE on note_head() and nothing
-- else: no table, no other schema. Neither holds DELETE on proposals or the ledger,
-- TRUNCATE, REFERENCES, TRIGGER, CREATE, TEMPORARY, membership or any attribute.

DO $provision$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='relaybrain_governor_reader') THEN
  CREATE ROLE relaybrain_governor_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
 END IF;
END $provision$;
ALTER ROLE relaybrain_governor_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_governor FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA rb_governor FROM PUBLIC;

GRANT USAGE ON SCHEMA rb_governor TO relaybrain_governor, relaybrain_governor_reader;
GRANT SELECT, INSERT ON rb_governor.proposals TO relaybrain_governor;
GRANT UPDATE(status, digest, committed, result_json) ON rb_governor.proposals TO relaybrain_governor;
GRANT SELECT, INSERT, DELETE ON rb_governor.jti TO relaybrain_governor;
GRANT EXECUTE ON FUNCTION rb_governor.append_event(uuid, jsonb), rb_governor.store_compartment(uuid, text, text)
 TO relaybrain_governor;
GRANT EXECUTE ON FUNCTION rb_governor.note_head(uuid, text) TO relaybrain_governor_reader;
