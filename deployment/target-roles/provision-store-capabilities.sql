-- RelayBrain capability provisioning of registered migrations 0015 and 0016 (default store). IDEMPOTENT.
--
-- Run as a SUPERUSER after the migration runner has applied 0015_rollback_verifier and 0016_vector_search, after
-- provision.sql, provision-store.sql and provision-erasure.sql:
--   psql -v ON_ERROR_STOP=1 -f deployment/target-roles/provision-store-capabilities.sql
-- Procedure: docs/migration-runner.md "Roles past migration 8".
--
-- Identity map (table row -> role):
--   Rollback verifier (rb_model.verify_rollback, 0015)  -> owned by relaybrain_migration_owner, the table owner, as
--                                                          the erasure path of 0014 is: it locks the preparation and
--                                                          the generation pointer and writes the verification
--                                                          journal; its only caller is the ingest worker
--                                                          (relaybrain_ingest), which prepares and activates rollbacks
--   Vector search owner (rb_model.search_projections)   -> relaybrain_vector_owner (NOLOGIN): SELECT on exactly the
--                                                          columns the bound search reads (listed per table below; no
--                                                          table-level SELECT), owner of the function like
--                                                          relaybrain_lexical_owner for rb_lexical.search_refs
--                                                          (provision.sql)
--   Vector search caller                                -> relaybrain_native (LOGIN, bound to one deployment and chain
--                                                          in rb_access.native_logins by bind-logins.sql): USAGE on
--                                                          rb_model and EXECUTE on the one function, no table right
-- No password, no membership, no PUBLIC grant, no table privilege for a login.
-- ATOMIC: the whole file is one transaction (BEGIN ... COMMIT below). With psql's ON_ERROR_STOP a failing statement
-- ends the session inside the open transaction, so the server rolls all of it back: a half-applied grant set (for
-- example the owner's table rights revoked but its column grants not yet given) cannot survive. Run it without
-- psql's single-transaction option: the file manages its own transaction.
BEGIN;

DO $provision$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='relaybrain_vector_owner') THEN
  CREATE ROLE relaybrain_vector_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
 END IF;
END $provision$;

-- Attributes are re-asserted on every run so a pre-existing role cannot keep wider ones.
ALTER ROLE relaybrain_vector_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
ALTER DEFAULT PRIVILEGES FOR ROLE relaybrain_vector_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- 0015 and 0016 revoke these themselves; repeated so the file states every new function's PUBLIC EXECUTE.
REVOKE ALL ON FUNCTION rb_model.immutable_verification(),rb_model.preparation_insert_guard(),rb_model.immutable_preparation(),
 rb_model.rollback_activation_guard(),rb_model.verify_rollback(uuid,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer) FROM PUBLIC;

-- ---- Rollback verifier (0015) ----
GRANT EXECUTE ON FUNCTION rb_model.verify_rollback(uuid,uuid) TO relaybrain_ingest;

-- ---- Bound vector search (0016) ----
GRANT USAGE ON SCHEMA rb_access,rb_publication,rb_authority,rb_content,rb_model TO relaybrain_vector_owner;
-- Every right of the owner on the seven tables is revoked first, so a re-run on a base that holds wider rights (the
-- first candidate of this file granted table-level SELECT on four of them) ends with exactly the columns below.
-- Revoking a table privilege revokes the column privileges of the same kind too.
REVOKE ALL ON rb_access.native_logins,rb_publication.heads,rb_authority.compartments,rb_content.revisions,
 rb_model.projections,rb_model.generation_heads,rb_model.processing_generations FROM relaybrain_vector_owner;
-- The columns the function's statements read (0016: the binding check, the generation head, COUNT_SQL, EXACT_SQL,
-- INDEX_SQL); tests/test_vector_search_live.py proves each one necessary (revoking it alone breaks the search).
GRANT SELECT(login_name,deployment_id,chain_id) ON rb_access.native_logins TO relaybrain_vector_owner;
GRANT SELECT(deployment_id,ref,compartment_id,content_sha256,kind,category,publication_version,tombstoned)
 ON rb_publication.heads TO relaybrain_vector_owner;
GRANT SELECT(deployment_id,id,state) ON rb_authority.compartments TO relaybrain_vector_owner;
GRANT SELECT(deployment_id,id,ref,publication_version,content_sha256) ON rb_content.revisions TO relaybrain_vector_owner;
GRANT SELECT(deployment_id,generation_id,revision_id,embedding) ON rb_model.projections TO relaybrain_vector_owner;
GRANT SELECT(deployment_id,generation_id) ON rb_model.generation_heads TO relaybrain_vector_owner;
GRANT SELECT(deployment_id,id,dimensions,metric,status) ON rb_model.processing_generations TO relaybrain_vector_owner;
ALTER FUNCTION rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer)
 OWNER TO relaybrain_vector_owner;
GRANT USAGE ON SCHEMA rb_model TO relaybrain_native;
GRANT EXECUTE ON FUNCTION rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer)
 TO relaybrain_native;

COMMIT;
