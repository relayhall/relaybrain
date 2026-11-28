-- RelayBrain provisioning of the ingest pipeline: registered migration 0018 and the S2 publication path (default store
-- N5). IDEMPOTENT.
--
-- Run as a SUPERUSER after the migration runner has applied 0018_lexical_chunks, after provision.sql,
-- provision-store.sql, provision-erasure.sql and provision-store-capabilities.sql:
--   psql -v ON_ERROR_STOP=1 -f deployment/target-roles/provision-ingest.sql
-- Procedure: docs/migration-runner.md "Roles past migration 8".
--
-- Identity map (table row -> role):
--   Ingest writer (the publication path, publication.py) -> relaybrain_ingest (LOGIN): the design's writer of
--                                                          ingested content (section 8.3, "its own writer role").
--                                                          It publishes heads: SELECT, INSERT and UPDATE of the
--                                                          (it now READS title, tombstoned, compartment_id, kind,
--                                                          category and byte_length too, to compare a head and to
--                                                          refuse an erased one; 0018's erased_head_guard refuses
--                                                          any update of an erased head whatever the grant)
--                                                          head columns a publication or a versioned tombstone
--                                                          changes (never ref or deployment_id: the 0003 trigger
--                                                          refuses identity changes anyway); it resolves the
--                                                          Compartment a source maps to only through the definer
--                                                          function rb_publication.ingest_compartment (0018), so
--                                                          it holds no right on rb_authority; it writes the chunk
--                                                          keyword rows of 0018. No DELETE, TRUNCATE, REFERENCES or
--                                                          TRIGGER anywhere; rb_lexical.entries stays owner-only.
--   Chunk keyword search owner                          -> relaybrain_lexical_owner (NOLOGIN, provision.sql), the
--   (rb_lexical.search_chunk_refs)                         owner of rb_lexical.search_refs: SELECT on exactly the
--                                                          columns the bound search reads.
--   Chunk keyword search caller                         -> relaybrain_native (LOGIN, bound by bind-logins.sql):
--                                                          EXECUTE on the one function, no table right.
-- No password, no membership, no PUBLIC grant. tests/test_store_roles_live.py censuses every table of the store
-- schemas for both store logins, so this file's rights are reviewed, not inherited.
-- ATOMIC: one transaction (BEGIN ... COMMIT); run it without psql's single-transaction option.
BEGIN;

REVOKE ALL ON FUNCTION rb_lexical.immutable_lexical_chunk() FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_lexical.search_chunk_refs(uuid,uuid,text,uuid[],text[],text[],integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_publication.ingest_compartment(uuid,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_erasure.erased_head_guard() FROM PUBLIC;

-- ---- Ingest writer: relaybrain_ingest ----
GRANT USAGE ON SCHEMA rb_publication,rb_lexical TO relaybrain_ingest;
-- Every right on the heads is re-stated from nothing, so a re-run on a base that holds other rights ends with these.
REVOKE ALL ON rb_publication.heads FROM relaybrain_ingest;
GRANT SELECT(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned)
 ON rb_publication.heads TO relaybrain_ingest;
GRANT INSERT(deployment_id,ref,compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned)
 ON rb_publication.heads TO relaybrain_ingest;
GRANT UPDATE(compartment_id,content_sha256,byte_length,title,kind,category,publication_version,tombstoned)
 ON rb_publication.heads TO relaybrain_ingest;
GRANT EXECUTE ON FUNCTION rb_publication.ingest_compartment(uuid,text) TO relaybrain_ingest;
GRANT SELECT,INSERT ON rb_lexical.lexical_chunks TO relaybrain_ingest;

-- ---- Chunk keyword search (0018) ----
GRANT USAGE ON SCHEMA rb_content TO relaybrain_lexical_owner;
REVOKE ALL ON rb_lexical.lexical_chunks FROM relaybrain_lexical_owner;
GRANT SELECT(deployment_id,revision_id,search_config,projection_version,lexemes) ON rb_lexical.lexical_chunks
 TO relaybrain_lexical_owner;
-- Revoked first, so a re-run leaves the column ACLs in the order the first run wrote (provision-store-capabilities.sql
-- re-grants the vector owner's the same way).
REVOKE ALL ON rb_content.revisions FROM relaybrain_lexical_owner;
GRANT SELECT(deployment_id,id,ref,publication_version,content_sha256) ON rb_content.revisions TO relaybrain_lexical_owner;
ALTER FUNCTION rb_lexical.search_chunk_refs(uuid,uuid,text,uuid[],text[],text[],integer) OWNER TO relaybrain_lexical_owner;
GRANT EXECUTE ON FUNCTION rb_lexical.search_chunk_refs(uuid,uuid,text,uuid[],text[],text[],integer) TO relaybrain_native;

COMMIT;
