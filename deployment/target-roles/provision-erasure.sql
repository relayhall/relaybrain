-- PROPOSAL (default store N2b), goes with 0014_erasure.sql: NOT part of deployment/target-roles until the owner
-- rules the migration. IDEMPOTENT. Run as a superuser after the proposal is applied and after provision-store.sql.
--
-- Identity map (table row -> role):
--   Erasure executor (the erasure path's only caller) -> relaybrain_erasure (LOGIN)
--   Table owner, compaction (VACUUM FULL)              -> relaybrain_migration_owner (from provision.sql; not a runtime
--                                                         login; PostgreSQL 16 lets only a table's owner VACUUM it)
--   Statistics rewrite (VACUUM FULL pg_statistic)     -> the database owner or a superuser, an operator act after
--                                                         close (PostgreSQL 16 lets no one else vacuum a catalog);
--                                                         no role here is given that power; relaybrain_erasure
--                                                         checks and journals it (mark/record_statistics)
-- relaybrain_erasure holds USAGE on rb_erasure and EXECUTE on the twelve functions of the path, nothing else: no
-- table privilege anywhere (no DELETE, no SELECT), no CREATE, TEMPORARY, membership or attribute. Every delete runs
-- inside rb_erasure.run_step as the table owner, under the guard triggers; the ingest worker and the store reader
-- get nothing in rb_erasure (the insert and head guards are SECURITY DEFINER triggers and need no grant).

DO $provision$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='relaybrain_erasure') THEN
  CREATE ROLE relaybrain_erasure NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
 END IF;
END $provision$;

-- Attributes are re-asserted on every run so a pre-existing role cannot keep wider ones.
ALTER ROLE relaybrain_erasure LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_erasure FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA rb_erasure FROM PUBLIC;
-- The replaced trigger functions keep their 0011/0012 ACL; repeated so this file states it.
REVOKE ALL ON FUNCTION rb_model.immutable_artifact(),rb_model.immutable_chunk(),rb_content.immutable_revision() FROM PUBLIC;

GRANT USAGE ON SCHEMA rb_erasure TO relaybrain_erasure;
GRANT EXECUTE ON FUNCTION rb_erasure.open(uuid,uuid,text),
 rb_erasure.run_step(uuid,uuid,text),
 rb_erasure.cas_candidates(uuid,uuid),
 rb_erasure.record_cas(uuid,uuid,text[],text[]),
 rb_erasure.horizon(uuid,uuid),
 rb_erasure.mark_horizon(uuid,uuid),
 rb_erasure.record_compaction(uuid,uuid),
 rb_erasure.close(uuid,uuid,jsonb),
 rb_erasure.mark_statistics(uuid,uuid),
 rb_erasure.record_statistics(uuid,uuid),
 rb_erasure.state(uuid,uuid),
 rb_erasure.open_requests(uuid) TO relaybrain_erasure;
