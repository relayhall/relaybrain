-- RelayBrain store-role provisioning past registered migration 8 (default store N1). IDEMPOTENT.
--
-- Run AFTER deployment/target-roles/provision.sql and AFTER the migration runner has applied the registered
-- migrations past 8 (rb_content, rb_jobs, rb_provider, rb_model; 0013 needs provision-vector.sql first), as a superuser:
--   psql -v ON_ERROR_STOP=1 -f deployment/target-roles/provision-store.sql
-- then provision-erasure.sql (0014) and provision-store-capabilities.sql (0015, 0016).
-- Procedure: docs/migration-runner.md "Roles past migration 8".
--
-- Identity map (table row -> role):
--   Object owner of every table in 9-12 -> relaybrain_migration_owner (from provision.sql; the runner
--                                          runs as it, so it owns what it migrates; never a runtime login)
--   Store writer (the ingest worker)    -> relaybrain_ingest (LOGIN)
--   Store reader (read paths)           -> relaybrain_store_reader (LOGIN); store tables only. N2 gave it the
--                                          publication and Compartment columns of the vector driver's
--                                          authorization join; since 0016 that join runs inside the bound
--                                          rb_model.search_projections as relaybrain_vector_owner, so they
--                                          are revoked below (nothing of 1-8 remains)
-- The capability logins of migrations 1-8 hold only EXECUTE on definer functions. The store adapters of
-- 9-12 (cas, jobs, provider_registry, generations, revisions, chunks, vector_artifacts) issue their own
-- statements, so the writer holds direct table privileges instead: SELECT and INSERT where an adapter
-- reads or inserts, UPDATE only on the exact columns an adapter updates, and only on the three tables
-- whose rows are mutable by design (jobs, generation status, the generation pointer). No login gets
-- DELETE, TRUNCATE, REFERENCES or TRIGGER, UPDATE on an append-only table, CREATE on any schema or on
-- the database, TEMPORARY, membership in another role, or a password from this file. The one EXECUTE is
-- the writer's on rb_model.ensure_projection_index (0013): a SECURITY DEFINER function that creates only
-- the derived per-generation HNSW index, because an index needs the table owner.
-- The census in tests/test_store_roles_live.py fails until every table in these four schemas is
-- classified for both logins, so a later migration cannot add a table that silently gets no review.

DO $provision$
DECLARE r text;
BEGIN
 FOREACH r IN ARRAY ARRAY['relaybrain_ingest','relaybrain_store_reader'] LOOP
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=r) THEN
   EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS',r);
  END IF;
 END LOOP;
END $provision$;

-- Attributes are re-asserted on every run so a pre-existing role cannot keep wider ones.
ALTER ROLE relaybrain_ingest LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
ALTER ROLE relaybrain_store_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

-- Temporary tables are DDL a runtime never needs; PUBLIC holds TEMPORARY on a new database by default.
DO $temporary$
BEGIN
 EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC',current_database());
END $temporary$;

-- The trigger functions of 0011/0012 only ever run as triggers. Functions created before provision.sql
-- revoked the PUBLIC EXECUTE default keep it, so it is revoked here whatever the order was.
REVOKE ALL ON FUNCTION rb_model.generation_guard(),rb_model.status_edge_guard(),rb_model.immutable_artifact(),
 rb_model.immutable_preparation(),rb_model.immutable_chunk(),rb_content.immutable_revision() FROM PUBLIC;
-- 0013 revokes these itself; repeated so the file states every store function's PUBLIC EXECUTE.
REVOKE ALL ON FUNCTION rb_model.projection_guard(),rb_model.ensure_projection_index(uuid,uuid) FROM PUBLIC;

-- ---- Store writer: relaybrain_ingest ----
GRANT USAGE ON SCHEMA rb_content,rb_jobs,rb_provider,rb_model,rb_publication TO relaybrain_ingest;
-- cas.ensure_object / EXISTING_SQL; revisions.GET_SQL joins objects.
GRANT SELECT,INSERT ON rb_content.objects TO relaybrain_ingest;
-- revisions.record re-reads the head row it records (the four columns of revisions.HEAD_SQL only).
GRANT SELECT(deployment_id,ref,publication_version,content_sha256) ON rb_publication.heads TO relaybrain_ingest;
GRANT SELECT,INSERT ON rb_content.revisions TO relaybrain_ingest;
-- jobs: enqueue inserts outbox + job; claim/renew/commit_stage/fail update the lease columns.
GRANT SELECT,INSERT ON rb_jobs.outbox TO relaybrain_ingest;
GRANT SELECT,INSERT ON rb_jobs.jobs TO relaybrain_ingest;
GRANT UPDATE(state,lease_owner,lease_epoch,lease_until,attempts,next_attempt_at) ON rb_jobs.jobs TO relaybrain_ingest;
GRANT SELECT,INSERT ON rb_provider.configs TO relaybrain_ingest;
-- generations: create, advance (status only), the pointer (insert once, expected-epoch replace), preparations.
GRANT SELECT,INSERT ON rb_model.processing_generations TO relaybrain_ingest;
GRANT UPDATE(status) ON rb_model.processing_generations TO relaybrain_ingest;
GRANT SELECT,INSERT ON rb_model.generation_heads TO relaybrain_ingest;
GRANT UPDATE(generation_id,publication_epoch) ON rb_model.generation_heads TO relaybrain_ingest;
GRANT SELECT,INSERT ON rb_model.rollback_preparations TO relaybrain_ingest;
GRANT SELECT,INSERT ON rb_model.vector_artifacts TO relaybrain_ingest;
GRANT SELECT,INSERT ON rb_model.chunks TO relaybrain_ingest;
-- projections.stage (0013): insert once, re-read on conflict; ensure_index creates the generation's index.
GRANT SELECT,INSERT ON rb_model.projections TO relaybrain_ingest;
GRANT EXECUTE ON FUNCTION rb_model.ensure_projection_index(uuid,uuid) TO relaybrain_ingest;

-- ---- Store reader: relaybrain_store_reader ----
-- Read paths only: no jobs, no rollback preparations or verifications, nothing outside the store schemas.
-- No grants, bindings, deployments, heads, Compartments or 1-8 function.
GRANT USAGE ON SCHEMA rb_content,rb_provider,rb_model TO relaybrain_store_reader;
GRANT SELECT ON rb_content.objects,rb_content.revisions,rb_provider.configs,rb_model.processing_generations,
 rb_model.generation_heads,rb_model.vector_artifacts,rb_model.chunks,rb_model.projections TO relaybrain_store_reader;
DO $digestion$
BEGIN
 IF to_regclass('rb_provider.digestion_settings') IS NOT NULL THEN
  GRANT SELECT,INSERT ON rb_provider.digestion_settings TO relaybrain_ingest;
  GRANT UPDATE(embeddings_mode,embeddings_provider,embeddings_provider_name,embeddings_endpoint,embeddings_egress_rule,embeddings_secret_ref,ocr_enabled,ocr_languages,ocr_provider,ocr_mode,ocr_provider_name,ocr_model,ocr_endpoint,ocr_egress_rule,ocr_secret_ref,ocr_max_pages,vision_enabled,vision_provider,vision_provider_name,vision_model,vision_endpoint,vision_egress_rule,vision_secret_ref,vision_max_tokens,transcription_enabled,transcription_provider,transcription_provider_name,transcription_model,transcription_endpoint,transcription_egress_rule,transcription_secret_ref,transcription_max_minutes_per_file,transcription_max_minutes_per_day,updated_by,updated_at) ON rb_provider.digestion_settings TO relaybrain_ingest;
  GRANT SELECT ON rb_provider.digestion_settings TO relaybrain_store_reader;
 END IF;
END $digestion$;
-- The authority columns N2 granted for the vector driver's direct statements, revoked (0016: the bound search reads
-- them as relaybrain_vector_owner). Revoking a table privilege revokes the column privileges of the same kind too.
REVOKE ALL ON rb_publication.heads,rb_authority.compartments FROM relaybrain_store_reader;
REVOKE ALL ON SCHEMA rb_publication,rb_authority FROM relaybrain_store_reader;
