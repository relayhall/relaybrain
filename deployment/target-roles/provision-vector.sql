-- pgvector prerequisite of registered migration 0013_projections (default store N2). IDEMPOTENT.
--
-- Run as a SUPERUSER, in the RelayBrain database, any time before the migration runner applies 0013:
--   psql -v ON_ERROR_STOP=1 -f deployment/target-roles/provision-vector.sql
-- Procedure: docs/migration-runner.md "Roles past migration 8" and docs/vector-projections.md.
--
-- pgvector is not a trusted extension (its control file has no `trusted = true`), so neither the migration
-- owner nor any login can create it. It lives in schema public, where the store's SQL names it
-- (public.vector, OPERATOR(public.<=>)); 0013 refuses when it is missing, in another schema, or older than
-- 0.8.0 (iterative index scans, design section 7.2). The structural schema snapshot leaves the extension out,
-- so installing it, or updating it later with ALTER EXTENSION, changes no recorded schema digest.
CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public;

DO $vector$
DECLARE v text; s text;
BEGIN
 SELECT e.extversion, n.nspname INTO v, s FROM pg_catalog.pg_extension e
  JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='vector';
 IF s IS DISTINCT FROM 'public' THEN
  RAISE EXCEPTION 'the vector extension is installed in schema %, the store requires schema public', s;
 END IF;
 IF pg_catalog.string_to_array(pg_catalog.split_part(v,'-',1),'.')::integer[] < ARRAY[0,8,0] THEN
  RAISE EXCEPTION 'pgvector % is installed; the store requires 0.8.0 or later (ALTER EXTENSION vector UPDATE)', v;
 END IF;
END $vector$;
