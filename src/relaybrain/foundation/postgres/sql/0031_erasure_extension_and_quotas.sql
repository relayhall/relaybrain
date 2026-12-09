-- Registered migration 0031: Erasure extension (transcripts, multimodal projections,
-- large-media chunks) and storage/transcription/external-spend quotas
-- (ATT-B7, Attachments & Digestion design sections 9 & 11; E1259, DD-7).
--
-- Role grants live in deployment/target-roles/provision-documents.sql and
-- deployment/target-roles/provision-documents-ingest.sql, never here.

DO $guard$
DECLARE
 owner_name text;
 is_super boolean;
BEGIN
 IF to_regclass('rb_documents.documents') IS NULL
   OR to_regprocedure('rb_documents.record_digestion(uuid,text,text,boolean,text,integer,text,text,text,integer)') IS NULL
   OR to_regclass('rb_provider.digestion_settings') IS NULL THEN
  RAISE EXCEPTION '0031_erasure_extension_and_quotas requires 0022, 0023, and 0030'
   USING ERRCODE='55000';
 END IF;
 IF to_regclass('rb_documents.large_media_chunks') IS NOT NULL
   OR to_regclass('rb_documents.quota_policies') IS NOT NULL THEN
  RAISE EXCEPTION '0031_erasure_extension_and_quotas is already applied'
   USING ERRCODE='55000';
 END IF;
 IF EXISTS(SELECT 1 FROM rb_erasure.requests WHERE closed_at IS NULL) THEN
  RAISE EXCEPTION '0031 refused: an erasure request is open; close it before extending erasure'
   USING ERRCODE='55006';
 END IF;
 SELECT r.rolsuper INTO is_super FROM pg_catalog.pg_roles r WHERE r.rolname=current_user;
 FOR owner_name IN
  SELECT t.tableowner FROM pg_catalog.pg_tables t
  WHERE (t.schemaname='rb_documents' AND t.tablename='documents')
     OR (t.schemaname='rb_erasure' AND t.tablename='requests')
     OR (t.schemaname='rb_publication' AND t.tablename='heads')
 LOOP
  IF NOT is_super AND owner_name IS DISTINCT FROM current_user THEN
   RAISE EXCEPTION '0031_erasure_extension_and_quotas requires ownership of document and erasure tables (owned by %)', owner_name
    USING ERRCODE='42501';
  END IF;
 END LOOP;
 IF EXISTS(
  SELECT 1 FROM pg_roles
  WHERE rolname IN ('relaybrain_governor','relaybrain_ingest','relaybrain_erasure')
   AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR rolinherit))
  OR EXISTS(
   SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member
   WHERE r.rolname IN ('relaybrain_governor','relaybrain_ingest','relaybrain_erasure')) THEN
  RAISE EXCEPTION '0031_erasure_extension_and_quotas refused: service role carries a forbidden attribute or membership'
   USING ERRCODE='42501';
 END IF;
END
$guard$;

-- 1. Digestion classification, transcript commitment, and embedding profile columns on rb_documents.documents (§11) -----
ALTER TABLE rb_documents.documents
 ADD COLUMN digest_class text NULL
  CONSTRAINT documents_digest_class_check CHECK (digest_class IS NULL OR digest_class IN ('text','image','audio','video','stored-only')),
 ADD COLUMN stored_only_reason text NULL,
 ADD COLUMN transcript_ref text NULL
  CONSTRAINT documents_transcript_ref_check CHECK (transcript_ref IS NULL OR transcript_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.transcript$'),
 ADD COLUMN transcript_sha256 text NULL
  CONSTRAINT documents_transcript_sha256_check CHECK (transcript_sha256 IS NULL OR transcript_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
 ADD COLUMN embedding_profile text NULL;

-- 2. Chunked large-media manifest table (§9, §11) ----------------------------------------------------------------------
-- Stores ordered <= 4 MiB CAS chunk commitments for chunked large-media uploads. Immutable; deleted ONLY during the
-- 'documents' step of an open erasure covering manifest_ref.
CREATE TABLE rb_documents.large_media_chunks(
 deployment_id uuid NOT NULL,
 manifest_ref text NOT NULL CHECK (manifest_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$'),
 chunk_index integer NOT NULL CHECK (chunk_index >= 0),
 chunk_sha256 text NOT NULL CHECK (chunk_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
 byte_length integer NOT NULL CHECK (byte_length > 0 AND byte_length <= 4194304),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (deployment_id, manifest_ref, chunk_index),
 FOREIGN KEY (deployment_id, manifest_ref) REFERENCES rb_documents.documents(deployment_id, ref)
);
CREATE INDEX large_media_chunks_by_sha256 ON rb_documents.large_media_chunks(deployment_id, chunk_sha256);
REVOKE ALL ON rb_documents.large_media_chunks FROM PUBLIC;

CREATE FUNCTION rb_documents.large_media_chunks_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='UPDATE' THEN
  RAISE EXCEPTION 'large media chunks are immutable' USING ERRCODE='23514';
 END IF;
 IF TG_OP='DELETE' THEN
  IF current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID))
    AND rb_erasure.covers_ref(OLD.deployment_id, OLD.manifest_ref) THEN
   RETURN OLD;
  END IF;
  RAISE EXCEPTION 'large media chunks are deleted only by erasure' USING ERRCODE='23514';
 END IF;
 IF current_user='relaybrain_governor' THEN
  IF rb_documents.erasure_open(NEW.deployment_id, NEW.manifest_ref) THEN
   RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
  END IF;
  IF EXISTS(SELECT 1 FROM rb_documents.documents d
    WHERE d.deployment_id=NEW.deployment_id AND d.ref=NEW.manifest_ref AND (d.erased OR d.tombstoned)) THEN
   RAISE EXCEPTION 'cannot attach chunks to an erased or tombstoned document' USING ERRCODE='55000';
  END IF;
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'large media chunks are written only through the governed door' USING ERRCODE='42501';
END $f$;
CREATE TRIGGER large_media_chunks_door BEFORE INSERT OR UPDATE OR DELETE ON rb_documents.large_media_chunks
 FOR EACH ROW EXECUTE FUNCTION rb_documents.large_media_chunks_door();
CREATE TRIGGER large_media_chunks_no_truncate BEFORE TRUNCATE ON rb_documents.large_media_chunks
 FOR EACH STATEMENT EXECUTE FUNCTION rb_erasure.no_truncate();

-- 3. Quotas & daily external spend cap tables (§9, §11) ----------------------------------------------------------------
CREATE TABLE rb_documents.quota_policies(
 deployment_id uuid PRIMARY KEY,
 account_daily_bytes bigint NOT NULL DEFAULT 1073741824 CHECK (account_daily_bytes > 0),
 account_lifetime_bytes bigint NOT NULL DEFAULT 10737418240 CHECK (account_lifetime_bytes > 0),
 default_project_bytes bigint NULL CHECK (default_project_bytes IS NULL OR default_project_bytes > 0),
 transcription_max_minutes_per_day integer NOT NULL DEFAULT 240 CHECK (transcription_max_minutes_per_day BETWEEN 1 AND 10080),
 external_daily_spend_cap_microusd bigint NULL CHECK (external_daily_spend_cap_microusd IS NULL OR external_daily_spend_cap_microusd >= 0),
 updated_by text,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON rb_documents.quota_policies FROM PUBLIC;

CREATE TABLE rb_documents.project_quotas(
 deployment_id uuid NOT NULL,
 project_id text NOT NULL CHECK (length(btrim(project_id)) > 0),
 max_bytes bigint NOT NULL CHECK (max_bytes > 0),
 updated_by text,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (deployment_id, project_id)
);
REVOKE ALL ON rb_documents.project_quotas FROM PUBLIC;

CREATE TABLE rb_documents.account_daily_usage(
 deployment_id uuid NOT NULL,
 account text NOT NULL CHECK (length(btrim(account)) > 0),
 day_utc date NOT NULL,
 transcription_seconds integer NOT NULL DEFAULT 0 CHECK (transcription_seconds >= 0),
 external_spend_microusd bigint NOT NULL DEFAULT 0 CHECK (external_spend_microusd >= 0),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (deployment_id, account, day_utc)
);
REVOKE ALL ON rb_documents.account_daily_usage FROM PUBLIC;

-- 4. Narrow SECURITY DEFINER quota & ingest metadata helpers -----------------------------------------------------------
CREATE FUNCTION rb_documents.account_lifetime_used_bytes(p_deployment uuid, p_account text) RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT coalesce(sum(byte_length), 0)::bigint
 FROM rb_documents.documents
 WHERE deployment_id=p_deployment AND owner_account=p_account AND NOT erased
$f$;

CREATE FUNCTION rb_documents.project_used_bytes(p_deployment uuid, p_project_id text) RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT coalesce(sum(byte_length), 0)::bigint
 FROM rb_documents.documents
 WHERE deployment_id=p_deployment AND project_id=p_project_id AND NOT erased
$f$;

CREATE FUNCTION rb_documents.check_and_record_transcription_seconds(
 p_deployment uuid,
 p_ref text,
 p_seconds integer,
 p_max_minutes integer DEFAULT NULL
) RETURNS TABLE(allowed boolean, used_seconds integer, limit_seconds integer, owner_account text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE
 v_account text;
 v_day date := (clock_timestamp() AT TIME ZONE 'UTC')::date;
 v_limit integer;
 v_used integer;
BEGIN
 IF p_deployment IS NULL OR p_ref IS NULL OR p_seconds IS NULL OR p_seconds < 0 THEN
  RAISE EXCEPTION 'invalid transcription quota arguments' USING ERRCODE='22023';
 END IF;
 SELECT d.owner_account INTO v_account
  FROM rb_documents.documents d WHERE d.deployment_id=p_deployment AND d.ref=p_ref;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'unknown document reference' USING ERRCODE='22023';
 END IF;
 IF p_max_minutes IS NOT NULL THEN
  v_limit := greatest(0, p_max_minutes) * 60;
 ELSE
  SELECT q.transcription_max_minutes_per_day * 60 INTO v_limit
   FROM rb_documents.quota_policies q WHERE q.deployment_id=p_deployment;
  IF NOT FOUND THEN
   SELECT s.transcription_max_minutes_per_day * 60 INTO v_limit
    FROM rb_provider.digestion_settings s WHERE s.deployment_id=p_deployment;
  END IF;
  v_limit := coalesce(v_limit, 240 * 60);
 END IF;
 INSERT INTO rb_documents.account_daily_usage(deployment_id, account, day_utc, transcription_seconds, external_spend_microusd)
 VALUES (p_deployment, v_account, v_day, 0, 0)
 ON CONFLICT (deployment_id, account, day_utc) DO NOTHING;
 SELECT u.transcription_seconds INTO v_used
  FROM rb_documents.account_daily_usage u
  WHERE u.deployment_id=p_deployment AND u.account=v_account AND u.day_utc=v_day
  FOR UPDATE;
 IF p_seconds = 0 THEN
  RETURN QUERY SELECT (v_used < v_limit), v_used, v_limit, v_account;
  RETURN;
 END IF;
 IF v_used + p_seconds > v_limit THEN
  RETURN QUERY SELECT false, v_used, v_limit, v_account;
  RETURN;
 END IF;
 UPDATE rb_documents.account_daily_usage u
  SET transcription_seconds = v_used + p_seconds, updated_at = clock_timestamp()
  WHERE u.deployment_id=p_deployment AND u.account=v_account AND u.day_utc=v_day
  RETURNING u.transcription_seconds INTO v_used;
 RETURN QUERY SELECT true, v_used, v_limit, v_account;
END $f$;

CREATE FUNCTION rb_documents.check_and_record_external_spend(
 p_deployment uuid,
 p_account text,
 p_microusd bigint,
 p_cap_microusd bigint DEFAULT NULL
) RETURNS TABLE(allowed boolean, used_microusd bigint, cap_microusd bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE
 v_account text := coalesce(nullif(btrim(p_account), ''), '__deployment__');
 v_day date := (clock_timestamp() AT TIME ZONE 'UTC')::date;
 v_cap bigint := p_cap_microusd;
 v_used bigint;
BEGIN
 IF p_deployment IS NULL OR p_microusd IS NULL OR p_microusd < 0 THEN
  RAISE EXCEPTION 'invalid external spend arguments' USING ERRCODE='22023';
 END IF;
 IF v_cap IS NULL THEN
  SELECT q.external_daily_spend_cap_microusd INTO v_cap
   FROM rb_documents.quota_policies q WHERE q.deployment_id=p_deployment;
 ELSIF v_cap < 0 THEN
  RAISE EXCEPTION 'invalid external spend cap' USING ERRCODE='22023';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtext('rb_documents.spend/' || p_deployment::text || '/' || v_day::text));
 SELECT coalesce(sum(u.external_spend_microusd), 0)::bigint INTO v_used
  FROM rb_documents.account_daily_usage u
  WHERE u.deployment_id=p_deployment AND u.day_utc=v_day;
 IF v_cap IS NOT NULL AND v_used + p_microusd > v_cap THEN
  RETURN QUERY SELECT false, v_used, v_cap;
  RETURN;
 END IF;
 IF p_microusd = 0 THEN
  RETURN QUERY SELECT (v_cap IS NULL OR v_used < v_cap), v_used, v_cap;
  RETURN;
 END IF;
 INSERT INTO rb_documents.account_daily_usage(deployment_id, account, day_utc, transcription_seconds, external_spend_microusd)
 VALUES (p_deployment, v_account, v_day, 0, p_microusd)
 ON CONFLICT (deployment_id, account, day_utc)
 DO UPDATE SET external_spend_microusd = rb_documents.account_daily_usage.external_spend_microusd + EXCLUDED.external_spend_microusd,
               updated_at = clock_timestamp();
 v_used := v_used + p_microusd;
 RETURN QUERY SELECT true, v_used, v_cap;
END $f$;

CREATE FUNCTION rb_documents.record_digestion_metadata(
 p_deployment uuid,
 p_ref text,
 p_digest_class text,
 p_stored_only_reason text,
 p_transcript_ref text,
 p_transcript_sha256 text,
 p_embedding_profile text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE
 d rb_documents.documents;
BEGIN
 IF p_deployment IS NULL OR p_ref IS NULL OR p_ref COLLATE "C" !~ '^doc/[0-9a-f]{32}$' THEN
  RAISE EXCEPTION 'not a document reference' USING ERRCODE='22023';
 END IF;
 SELECT * INTO d FROM rb_documents.documents WHERE deployment_id=p_deployment AND ref=p_ref FOR UPDATE;
 IF NOT FOUND OR d.tombstoned OR d.erased OR rb_documents.erasure_open(p_deployment, p_ref) THEN
  RETURN false;
 END IF;
 IF p_transcript_ref IS NOT NULL AND p_transcript_ref IS DISTINCT FROM (p_ref || '.transcript') THEN
  RAISE EXCEPTION 'transcript_ref must target the document''s .transcript head' USING ERRCODE='23514';
 END IF;
 PERFORM set_config('rb_documents.ingest_door', p_deployment::text || '/' || p_ref, true);
 UPDATE rb_documents.documents
  SET digest_class=coalesce(p_digest_class, digest_class),
      stored_only_reason=coalesce(p_stored_only_reason, stored_only_reason),
      transcript_ref=coalesce(p_transcript_ref, transcript_ref),
      transcript_sha256=coalesce(p_transcript_sha256, transcript_sha256),
      embedding_profile=coalesce(p_embedding_profile, embedding_profile)
  WHERE deployment_id=p_deployment AND ref=p_ref;
 PERFORM set_config('rb_documents.ingest_door', '', true);
 RETURN true;
END $f$;

-- 5. Document door & head/revision doors extended for .transcript and new metadata columns -------------------------------
CREATE OR REPLACE FUNCTION rb_documents.erasure_open(p_deployment uuid, p_ref text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT EXISTS(SELECT 1 FROM rb_erasure.requests q WHERE q.deployment_id=p_deployment
  AND q.ref=CASE WHEN p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.(text|transcript)$'
    THEN substring(p_ref from 1 for 36) ELSE p_ref END
  AND q.closed_at IS NULL)
$f$;

CREATE OR REPLACE FUNCTION rb_documents.admit_derived_head(p_deployment uuid, p_ref text, p_compartment uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.(text|transcript)$'
  AND EXISTS(
   SELECT 1 FROM rb_documents.documents d
   JOIN rb_publication.heads h ON h.deployment_id=d.deployment_id AND h.ref=d.ref
   WHERE d.deployment_id=p_deployment
    AND d.ref=substring(p_ref from 1 for 36)
    AND NOT d.tombstoned
    AND NOT d.review_paused
    AND NOT d.erased
    AND NOT rb_documents.erasure_open(d.deployment_id, d.ref)
    AND d.compartment_id=p_compartment
    AND NOT h.tombstoned
    AND h.compartment_id=d.compartment_id)
$f$;

CREATE OR REPLACE FUNCTION rb_documents.native_readable_refs(p_deployment uuid, p_chain uuid, p_refs text[])
RETURNS SETOF text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
BEGIN
 IF NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins l
  WHERE l.login_name=session_user AND l.deployment_id=p_deployment AND l.chain_id=p_chain) THEN
  RAISE EXCEPTION 'native login binding refused' USING ERRCODE='42501';
 END IF;
 IF p_refs IS NULL OR cardinality(p_refs) > 1000 THEN
  RAISE EXCEPTION 'readable refs bounds' USING ERRCODE='22023';
 END IF;
 RETURN QUERY
 SELECT r.ref FROM unnest(p_refs) AS r(ref)
 WHERE r.ref IS NOT NULL AND (
  r.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}(\.(text|transcript))?$'
  OR EXISTS(
   SELECT 1 FROM rb_documents.documents d
   JOIN rb_publication.heads ho ON ho.deployment_id=d.deployment_id AND ho.ref=d.ref
   JOIN rb_publication.heads hr ON hr.deployment_id=d.deployment_id AND hr.ref=r.ref
   WHERE d.deployment_id=p_deployment
    AND d.ref=substring(r.ref from 1 for 36)
    AND NOT d.tombstoned AND NOT d.review_paused AND NOT d.erased
    AND NOT ho.tombstoned
    AND hr.compartment_id=d.compartment_id AND ho.compartment_id=d.compartment_id));
END $f$;

CREATE OR REPLACE FUNCTION rb_documents.orphan_referenced(p_digest text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT EXISTS(SELECT 1 FROM rb_content.objects WHERE digest=p_digest)
  OR EXISTS(SELECT 1 FROM rb_content.revisions WHERE content_sha256=p_digest)
  OR EXISTS(SELECT 1 FROM rb_model.vector_artifacts WHERE vector_blob_hash=p_digest)
  OR EXISTS(
   SELECT 1 FROM rb_documents.documents d
   WHERE NOT d.erased
    AND (d.quarantine_sha256=p_digest OR d.released_sha256=p_digest
         OR d.derived_sha256=p_digest OR d.transcript_sha256=p_digest))
  OR EXISTS(
   SELECT 1 FROM rb_governor.document_proposals
   WHERE sha256=p_digest AND state IN ('open','committing'))
  OR EXISTS(
   SELECT 1 FROM rb_documents.large_media_chunks m
   WHERE m.chunk_sha256=p_digest)
$f$;

CREATE OR REPLACE FUNCTION rb_documents.record_digestion(
 p_deployment uuid,
 p_ref text,
 p_digestion_state text,
 p_review_paused boolean,
 p_quarantine_sha256 text,
 p_quarantine_length integer,
 p_derived_ref text,
 p_derived_sha256 text,
 p_enriched_by text,
 p_page_count integer
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE
 d rb_documents.documents;
 v_original_sha256 text;
BEGIN
 IF p_deployment IS NULL OR p_ref IS NULL OR p_ref COLLATE "C" !~ '^doc/[0-9a-f]{32}$' THEN
  RAISE EXCEPTION 'not a document reference' USING ERRCODE='22023';
 END IF;
 IF p_digestion_state IS NULL OR NOT (
  p_digestion_state IN ('done','quarantined')
  OR p_digestion_state COLLATE "C" ~ '^absent:[a-z0-9_-]{1,64}$'
 ) THEN
  RAISE EXCEPTION 'invalid digestion outcome state' USING ERRCODE='22023';
 END IF;
 IF p_review_paused IS NULL THEN
  RAISE EXCEPTION 'review_paused is required' USING ERRCODE='22023';
 END IF;
 IF p_digestion_state<>'done' AND (p_derived_ref IS NOT NULL OR p_derived_sha256 IS NOT NULL) THEN
  RAISE EXCEPTION 'only a done binary original carries a derived head' USING ERRCODE='23514';
 END IF;
 IF p_digestion_state='quarantined' THEN
  IF NOT p_review_paused
    OR p_quarantine_sha256 IS NULL
    OR p_quarantine_length IS NULL THEN
   RAISE EXCEPTION 'quarantined digestion requires review_paused and commitment only (no derived head)'
    USING ERRCODE='23514';
  END IF;
 END IF;
 SELECT h.content_sha256 INTO v_original_sha256
  FROM rb_publication.heads h WHERE h.deployment_id=p_deployment AND h.ref=p_ref FOR KEY SHARE;
 SELECT * INTO d FROM rb_documents.documents WHERE deployment_id=p_deployment AND ref=p_ref FOR UPDATE;
 IF NOT FOUND OR d.tombstoned OR d.erased OR rb_documents.erasure_open(p_deployment, p_ref) THEN
  RETURN false;
 END IF;
 IF d.review_paused AND NOT p_review_paused THEN
  RAISE EXCEPTION 'ingest never lifts a review pause; only the owner''s review-release does' USING ERRCODE='42501';
 END IF;
 IF d.review_paused OR NOT (
  d.digestion_state='queued'
  OR (d.digestion_state='quarantined' AND d.released_sha256 IS NOT NULL)
 ) THEN
  RETURN false;
 END IF;
 IF p_digestion_state='done' THEN
  IF p_review_paused THEN
   RAISE EXCEPTION 'done digestion requires unpaused document' USING ERRCODE='23514';
  END IF;
  IF d.media_type IN ('text/markdown','text/plain') THEN
   IF p_derived_ref IS NOT NULL OR p_derived_sha256 IS NOT NULL THEN
    RAISE EXCEPTION 'text originals have no derived head' USING ERRCODE='23514';
   END IF;
   IF d.released_sha256 IS NOT NULL AND v_original_sha256 IS DISTINCT FROM d.released_sha256 THEN
    RAISE EXCEPTION 'a released re-run publishes only the released text' USING ERRCODE='23514';
   END IF;
  ELSE
   IF p_derived_ref IS NULL OR p_derived_ref NOT IN (p_ref || '.text', p_ref || '.transcript') OR p_derived_sha256 IS NULL THEN
    RAISE EXCEPTION 'binary done digestion requires derived .text commitment' USING ERRCODE='23514';
   END IF;
   IF d.released_sha256 IS NOT NULL AND p_derived_sha256 IS DISTINCT FROM d.released_sha256 THEN
    RAISE EXCEPTION 'a released re-run publishes only the released text' USING ERRCODE='23514';
   END IF;
  END IF;
 END IF;
 PERFORM set_config('rb_documents.ingest_door', p_deployment::text || '/' || p_ref, true);
 UPDATE rb_documents.documents
  SET digestion_state=p_digestion_state,
      review_paused=p_review_paused,
      quarantine_sha256=p_quarantine_sha256,
      quarantine_length=p_quarantine_length,
      derived_ref=CASE WHEN p_derived_ref=p_ref || '.text' THEN p_derived_ref ELSE derived_ref END,
      derived_sha256=CASE WHEN p_derived_ref=p_ref || '.text' THEN p_derived_sha256 ELSE derived_sha256 END,
      transcript_ref=CASE WHEN p_derived_ref=p_ref || '.transcript' THEN p_derived_ref ELSE transcript_ref END,
      transcript_sha256=CASE WHEN p_derived_ref=p_ref || '.transcript' THEN p_derived_sha256 ELSE transcript_sha256 END,
      enriched_by=p_enriched_by,
      page_count=coalesce(p_page_count, page_count)
  WHERE deployment_id=p_deployment AND ref=p_ref;
 PERFORM set_config('rb_documents.ingest_door', '', true);
 RETURN true;
END $f$;

CREATE OR REPLACE FUNCTION rb_documents.document_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'document rows are never deleted; erasure redacts them' USING ERRCODE='23514';
 END IF;
 IF current_user='relaybrain_governor' THEN
  IF TG_OP='UPDATE' THEN
   IF ROW(
    NEW.deployment_id,NEW.ref,NEW.compartment_id,NEW.owner_account,NEW.captured_by,NEW.authority,
    NEW.project_id,NEW.task_id,NEW.media_type,NEW.byte_length,NEW.page_count,NEW.original_filename,
    NEW.probe_verdicts,NEW.digestion_state,NEW.quarantine_sha256,NEW.quarantine_length,
    NEW.derived_ref,NEW.derived_sha256,NEW.enriched_by,NEW.erased,NEW.created_at,
    NEW.digest_class,NEW.stored_only_reason,NEW.transcript_ref,NEW.transcript_sha256,NEW.embedding_profile)
    IS DISTINCT FROM ROW(
    OLD.deployment_id,OLD.ref,OLD.compartment_id,OLD.owner_account,OLD.captured_by,OLD.authority,
    OLD.project_id,OLD.task_id,OLD.media_type,OLD.byte_length,OLD.page_count,OLD.original_filename,
    OLD.probe_verdicts,OLD.digestion_state,OLD.quarantine_sha256,OLD.quarantine_length,
    OLD.derived_ref,OLD.derived_sha256,OLD.enriched_by,OLD.erased,OLD.created_at,
    OLD.digest_class,OLD.stored_only_reason,OLD.transcript_ref,OLD.transcript_sha256,OLD.embedding_profile) THEN
    RAISE EXCEPTION 'immutable document column' USING ERRCODE='42501';
   END IF;
   IF OLD.erased THEN
    RAISE EXCEPTION 'the document was erased and is never written again' USING ERRCODE='55000';
   END IF;
  ELSE
   IF NEW.erased THEN
    RAISE EXCEPTION 'a new document cannot be inserted as erased' USING ERRCODE='23514';
   END IF;
  END IF;
  IF rb_documents.erasure_open(NEW.deployment_id, NEW.ref) THEN
   RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
  END IF;
  RETURN NEW;
 END IF;
 IF TG_OP='UPDATE' AND current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
  IF rb_erasure.covers_ref(OLD.deployment_id, OLD.ref)
    AND NEW.erased AND NEW.tombstoned
    AND NEW.original_filename IS NULL AND NEW.probe_verdicts IS NULL
    AND NEW.page_count IS NULL AND NEW.enriched_by IS NULL
    AND NEW.digest_class IS NULL AND NEW.stored_only_reason IS NULL
    AND NEW.transcript_ref IS NULL AND NEW.embedding_profile IS NULL
    AND ROW(NEW.deployment_id,NEW.ref,NEW.compartment_id,NEW.tombstoned,NEW.byte_length,
            NEW.quarantine_sha256,NEW.quarantine_length,NEW.released_sha256,NEW.derived_sha256,NEW.transcript_sha256)
        IS NOT DISTINCT FROM ROW(OLD.deployment_id,OLD.ref,OLD.compartment_id,OLD.tombstoned,OLD.byte_length,
            OLD.quarantine_sha256,OLD.quarantine_length,OLD.released_sha256,OLD.derived_sha256,OLD.transcript_sha256) THEN
   RETURN NEW;
  END IF;
  IF current_setting('rb_documents.ingest_door', true)=(OLD.deployment_id::text || '/' || OLD.ref)
    AND NOT OLD.tombstoned AND NOT OLD.erased AND NOT NEW.erased
    AND NOT rb_documents.erasure_open(OLD.deployment_id, OLD.ref)
    AND ROW(NEW.deployment_id,NEW.ref,NEW.compartment_id,NEW.owner_account,NEW.captured_by,NEW.authority,
            NEW.project_id,NEW.task_id,NEW.media_type,NEW.byte_length,NEW.original_filename,NEW.probe_verdicts,
            NEW.released_sha256,NEW.tombstoned,NEW.erased,NEW.created_at)
        IS NOT DISTINCT FROM ROW(OLD.deployment_id,OLD.ref,OLD.compartment_id,OLD.owner_account,OLD.captured_by,OLD.authority,
            OLD.project_id,OLD.task_id,OLD.media_type,OLD.byte_length,OLD.original_filename,OLD.probe_verdicts,
            OLD.released_sha256,OLD.tombstoned,OLD.erased,OLD.created_at) THEN
   RETURN NEW;
  END IF;
 END IF;
 RAISE EXCEPTION 'documents are written only through the governed door' USING ERRCODE='42501';
END $f$;

CREATE OR REPLACE FUNCTION rb_notes.head_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE
 v_note boolean;
 v_doc_orig boolean;
 v_doc_text boolean;
 v_expected_cat text;
BEGIN
 v_note := starts_with(NEW.ref,'note/') OR starts_with(NEW.category,'relaybrain:note-');
 v_doc_orig := NEW.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' OR NEW.category='relaybrain:document';
 v_doc_text := NEW.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.(text|transcript)$'
  OR NEW.category IN ('relaybrain:document-text','relaybrain:document-transcript');
 IF TG_OP='UPDATE' THEN
  v_note := v_note OR starts_with(OLD.ref,'note/') OR starts_with(OLD.category,'relaybrain:note-');
  v_doc_orig := v_doc_orig OR OLD.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' OR OLD.category='relaybrain:document';
  v_doc_text := v_doc_text OR OLD.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.(text|transcript)$'
   OR OLD.category IN ('relaybrain:document-text','relaybrain:document-transcript');
 END IF;
 IF current_user='relaybrain_governor' THEN
  IF v_note THEN
   IF NOT (starts_with(NEW.ref,'note/') AND starts_with(NEW.category,'relaybrain:note-'))
     OR (TG_OP='UPDATE' AND NOT (starts_with(OLD.ref,'note/') AND starts_with(OLD.category,'relaybrain:note-'))) THEN
    RAISE EXCEPTION 'the governor writes notes only' USING ERRCODE='42501';
   END IF;
   IF TG_OP='UPDATE' THEN
    IF EXISTS(SELECT 1 FROM rb_notes.notes n WHERE n.deployment_id=OLD.deployment_id AND n.ref=OLD.ref AND n.note_type IS NULL) THEN
     RAISE EXCEPTION 'the note was erased and is never written again' USING ERRCODE='55000';
    END IF;
   END IF;
   IF NEW.ref COLLATE "C" !~ '^note/[0-9a-f]{32}$' OR NEW.category COLLATE "C" !~ '^relaybrain:note-[a-z][a-z0-9-]{0,31}$'
     OR NEW.kind<>'docs' OR NEW.category='relaybrain:note-erased' THEN
    RAISE EXCEPTION 'note head shape' USING ERRCODE='23514';
   END IF;
   IF TG_OP='UPDATE' THEN
    IF NEW.compartment_id<>OLD.compartment_id THEN
     RAISE EXCEPTION 'a note does not move between compartments' USING ERRCODE='23514';
    END IF;
   END IF;
   RETURN NEW;
  ELSIF v_doc_orig THEN
   IF NEW.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}$' OR NEW.kind<>'docs' OR NEW.category<>'relaybrain:document'
     OR (TG_OP='UPDATE' AND (OLD.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}$' OR OLD.category<>'relaybrain:document')) THEN
    RAISE EXCEPTION 'document head shape' USING ERRCODE='23514';
   END IF;
   IF TG_OP='UPDATE' THEN
    IF EXISTS(SELECT 1 FROM rb_documents.documents d WHERE d.deployment_id=OLD.deployment_id AND d.ref=OLD.ref AND d.erased) THEN
     RAISE EXCEPTION 'the document was erased and is never written again' USING ERRCODE='55000';
    END IF;
    IF NEW.compartment_id<>OLD.compartment_id OR NEW.publication_version<>OLD.publication_version+1 THEN
     RAISE EXCEPTION 'a document does not move between compartments and advances its version by 1' USING ERRCODE='23514';
    END IF;
   ELSE
    IF NEW.publication_version<>1 THEN
     RAISE EXCEPTION 'a new document head must start at version 1' USING ERRCODE='23514';
    END IF;
   END IF;
   IF rb_documents.erasure_open(NEW.deployment_id, NEW.ref) THEN
    RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
   END IF;
   RETURN NEW;
  ELSIF v_doc_text THEN
   IF TG_OP='INSERT' THEN
    RAISE EXCEPTION 'the governor writes notes only' USING ERRCODE='42501';
   END IF;
   v_expected_cat := CASE WHEN NEW.ref LIKE '%.transcript' THEN 'relaybrain:document-transcript' ELSE 'relaybrain:document-text' END;
   IF NEW.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}\.(text|transcript)$' OR NEW.kind<>'docs' OR NEW.category<>v_expected_cat
     OR OLD.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}\.(text|transcript)$' OR OLD.category<>v_expected_cat THEN
    RAISE EXCEPTION 'derived document head shape' USING ERRCODE='23514';
   END IF;
   IF rb_documents.erasure_open(NEW.deployment_id, NEW.ref) THEN
    RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
   END IF;
   IF NOT NEW.tombstoned
     OR ROW(NEW.compartment_id,NEW.content_sha256,NEW.byte_length,NEW.title,NEW.kind,NEW.category)
        IS DISTINCT FROM ROW(OLD.compartment_id,OLD.content_sha256,OLD.byte_length,OLD.title,OLD.kind,OLD.category)
     OR NEW.publication_version<>OLD.publication_version+1 THEN
    RAISE EXCEPTION 'the governor may only tombstone a derived document head' USING ERRCODE='42501';
   END IF;
   RETURN NEW;
  ELSE
   RAISE EXCEPTION 'the governor writes notes only' USING ERRCODE='42501';
  END IF;
 END IF;
 IF v_note THEN
  IF TG_OP='UPDATE' AND current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
   IF rb_erasure.covers_ref(OLD.deployment_id, OLD.ref) THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';
 END IF;
 IF v_doc_orig THEN
  IF TG_OP='UPDATE' AND current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
   IF rb_erasure.covers_ref(OLD.deployment_id, OLD.ref) THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'only the governor writes document heads' USING ERRCODE='42501';
 END IF;
 IF v_doc_text THEN
  IF TG_OP='UPDATE' AND current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
   IF rb_erasure.covers_ref(OLD.deployment_id, OLD.ref) THEN RETURN NEW; END IF;
  END IF;
  IF current_user='relaybrain_ingest' THEN
   IF TG_OP='UPDATE' THEN
    RAISE EXCEPTION 'derived document heads cannot be updated by ingest' USING ERRCODE='42501';
   END IF;
   v_expected_cat := CASE WHEN NEW.ref LIKE '%.transcript' THEN 'relaybrain:document-transcript' ELSE 'relaybrain:document-text' END;
   IF NEW.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}\.(text|transcript)$' OR NEW.kind<>'docs' OR NEW.category<>v_expected_cat
     OR NEW.publication_version<>1 OR NEW.tombstoned THEN
    RAISE EXCEPTION 'derived document head shape' USING ERRCODE='23514';
   END IF;
   IF NOT rb_documents.admit_derived_head(NEW.deployment_id, NEW.ref, NEW.compartment_id) THEN
    RAISE EXCEPTION 'derived document head requires a live released original in the same compartment'
     USING ERRCODE='42501';
   END IF;
   RETURN NEW;
  END IF;
  RAISE EXCEPTION 'only the governor or ingest writes document heads' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $f$;

CREATE OR REPLACE FUNCTION rb_notes.revision_door() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF current_user='relaybrain_governor' THEN
  IF NEW.ref COLLATE "C" !~ '^(note|doc)/[0-9a-f]{32}$' THEN
   RAISE EXCEPTION 'the governor writes notes only' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
 END IF;
 IF starts_with(NEW.ref,'note/') THEN
  IF current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
   IF rb_erasure.covers_ref(NEW.deployment_id, NEW.ref) THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'notes are written only through the governed door' USING ERRCODE='42501';
 END IF;
 IF NEW.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' THEN
  IF current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
   IF rb_erasure.covers_ref(NEW.deployment_id, NEW.ref) THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'only the governor writes document original revisions' USING ERRCODE='42501';
 END IF;
 IF NEW.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.(text|transcript)$' THEN
  IF current_user='relaybrain_ingest' THEN
   RETURN NEW;
  END IF;
  IF current_user=pg_get_userbyid((SELECT c.relowner FROM pg_class c WHERE c.oid=TG_RELID)) THEN
   IF rb_erasure.covers_ref(NEW.deployment_id, NEW.ref) THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'only ingest writes derived document revisions' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $f$;

-- 6. Erasure path extended to .transcript heads, multimodal projections, and rb_documents.large_media_chunks --------
-- All X1..X27 mutation-proof anchors preserved verbatim.
INSERT INTO rb_erasure.table_registry(table_rel, added_by)
 VALUES('rb_documents.large_media_chunks'::regclass, '0031_erasure_extension_and_quotas');

CREATE OR REPLACE FUNCTION rb_erasure.covers_ref(p_deployment uuid, p_ref text) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT EXISTS(SELECT 1 FROM rb_erasure.requests q
  WHERE rb_erasure.current_request(p_deployment)=q.id AND q.deployment_id=p_deployment
   AND q.closed_at IS NULL
   AND (q.ref=p_ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND p_ref IN (q.ref || '.text', q.ref || '.transcript')))) $f$;

CREATE OR REPLACE FUNCTION rb_erasure.digest_referenced(p_deployment uuid, p_ref text, p_digest text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT EXISTS(SELECT 1 FROM rb_content.revisions r WHERE r.content_sha256=p_digest)
  OR EXISTS(SELECT 1 FROM rb_model.vector_artifacts a WHERE a.vector_blob_hash=p_digest)
  OR EXISTS(SELECT 1 FROM rb_lexical.entries e WHERE e.content_sha256=p_digest)
  OR EXISTS(SELECT 1 FROM rb_publication.heads h WHERE h.content_sha256=p_digest
    AND NOT (h.deployment_id=p_deployment
     AND (h.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND h.ref IN (p_ref || '.text', p_ref || '.transcript')))))
  OR EXISTS(SELECT 1 FROM rb_documents.documents d WHERE NOT d.erased
    AND NOT (d.deployment_id=p_deployment AND d.ref=p_ref)
    AND (d.quarantine_sha256=p_digest OR d.released_sha256=p_digest OR d.derived_sha256=p_digest OR d.transcript_sha256=p_digest))
  OR EXISTS(SELECT 1 FROM rb_documents.large_media_chunks m
    WHERE m.deployment_id=p_deployment AND m.manifest_ref<>p_ref AND m.chunk_sha256=p_digest) $f$;

CREATE OR REPLACE FUNCTION rb_erasure.plan_of(p_deployment uuid, p_ref text) RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT jsonb_build_object(
  'revisions', coalesce((SELECT jsonb_agg(r.id::text ORDER BY r.ref COLLATE "C", r.publication_version, r.id) FROM rb_content.revisions r
    WHERE r.deployment_id=p_deployment
     AND (r.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND r.ref IN (p_ref || '.text', p_ref || '.transcript')))), '[]'::jsonb),
  'artifacts', coalesce((SELECT jsonb_agg(x ORDER BY x->>0, x->>1) FROM (
    SELECT DISTINCT jsonb_build_array(g.embedding_fingerprint, c.content_hash) AS x
    FROM rb_content.revisions r
    JOIN rb_model.chunks c ON c.deployment_id=r.deployment_id AND c.revision_id=r.id
    JOIN rb_model.processing_generations g ON g.deployment_id=c.deployment_id AND g.id=c.generation_id
    WHERE r.deployment_id=p_deployment
     AND (r.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND r.ref IN (p_ref || '.text', p_ref || '.transcript')))
    UNION
    SELECT DISTINCT jsonb_build_array(g.embedding_fingerprint, c.content_hash) AS x
    FROM rb_content.revisions r
    JOIN rb_model.projections p ON p.deployment_id=r.deployment_id AND p.revision_id=r.id
    JOIN rb_model.chunks c ON c.deployment_id=p.deployment_id AND c.revision_id=p.revision_id
     AND c.generation_id=p.generation_id AND c.ordinal=p.ordinal
    JOIN rb_model.processing_generations g ON g.deployment_id=p.deployment_id AND g.id=p.generation_id
    WHERE r.deployment_id=p_deployment
     AND (r.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND r.ref IN (p_ref || '.text', p_ref || '.transcript')))) q), '[]'::jsonb),
  'digests', coalesce((SELECT jsonb_agg(DISTINCT dg ORDER BY dg) FROM (
    SELECT r.content_sha256 AS dg FROM rb_content.revisions r
     WHERE r.deployment_id=p_deployment
      AND (r.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND r.ref IN (p_ref || '.text', p_ref || '.transcript')))
    UNION SELECT e.content_sha256 FROM rb_lexical.entries e
     WHERE e.deployment_id=p_deployment
      AND (e.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND e.ref IN (p_ref || '.text', p_ref || '.transcript')))
    UNION SELECT h.content_sha256 FROM rb_publication.heads h
     WHERE h.deployment_id=p_deployment
      AND (h.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND h.ref IN (p_ref || '.text', p_ref || '.transcript')))
    UNION SELECT a.vector_blob_hash FROM rb_model.chunks c
     JOIN rb_content.revisions r ON r.deployment_id=c.deployment_id AND r.id=c.revision_id
     JOIN rb_model.processing_generations g ON g.deployment_id=c.deployment_id AND g.id=c.generation_id
     JOIN rb_model.vector_artifacts a ON a.deployment_id=c.deployment_id AND a.embedding_fingerprint=g.embedding_fingerprint AND a.input_hash=c.content_hash
     WHERE r.deployment_id=p_deployment
      AND (r.ref=p_ref OR (p_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND r.ref IN (p_ref || '.text', p_ref || '.transcript')))
    UNION SELECT u FROM rb_documents.documents doc,
     unnest(ARRAY[doc.quarantine_sha256, doc.released_sha256, doc.derived_sha256, doc.transcript_sha256]) u
     WHERE doc.deployment_id=p_deployment AND doc.ref=p_ref AND u IS NOT NULL
    UNION SELECT m.chunk_sha256 FROM rb_documents.large_media_chunks m
     WHERE m.deployment_id=p_deployment AND m.manifest_ref=p_ref) u), '[]'::jsonb),
  'links', coalesce((SELECT jsonb_agg(jsonb_build_array(l.from_version, l.token) ORDER BY l.from_version, l.token)
     FROM rb_notes.links l WHERE l.deployment_id=p_deployment AND l.from_ref=p_ref), '[]'::jsonb)) $f$;

CREATE OR REPLACE FUNCTION rb_erasure.run_step(p_deployment uuid, p_request uuid, p_step text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests; n bigint := 0; m bigint := 0; done bigint; v_detail jsonb := '{}'::jsonb;
BEGIN
 IF p_step IS NULL OR p_step NOT IN ('lexical','projections','chunks','artifacts','notes','documents','revisions','objects','head') THEN
  RAISE EXCEPTION 'not a database erasure step: %', p_step USING ERRCODE='22023';
 END IF;
 q := rb_erasure.lock_request(p_deployment, p_request);
 SELECT affected INTO done FROM rb_erasure.steps WHERE deployment_id=p_deployment AND request_id=p_request AND step=p_step;
 IF FOUND THEN RETURN done; END IF;
 PERFORM rb_erasure.require_previous(p_deployment, p_request, p_step);
 PERFORM rb_erasure.require_plan_complete(p_deployment, q.ref, q.plan);
 PERFORM set_config('rb_erasure.request', p_deployment::text||'/'||p_request::text, true);
 IF p_step='lexical' THEN
  DELETE FROM rb_lexical.entries WHERE deployment_id=p_deployment
   AND (ref=q.ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND ref IN (q.ref || '.text', q.ref || '.transcript')));
  GET DIAGNOSTICS n = ROW_COUNT;
 ELSIF p_step='projections' THEN
  DELETE FROM rb_model.projections p USING rb_content.revisions r
   WHERE r.deployment_id=p_deployment
   AND (r.ref=q.ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND r.ref IN (q.ref || '.text', q.ref || '.transcript')))
   AND p.deployment_id=r.deployment_id AND p.revision_id=r.id;
  GET DIAGNOSTICS n = ROW_COUNT;
 ELSIF p_step='chunks' THEN
  DELETE FROM rb_model.chunks c USING rb_content.revisions r
   WHERE r.deployment_id=p_deployment
   AND (r.ref=q.ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND r.ref IN (q.ref || '.text', q.ref || '.transcript')))
   AND c.deployment_id=r.deployment_id AND c.revision_id=r.id;
  GET DIAGNOSTICS n = ROW_COUNT;
 ELSIF p_step='artifacts' THEN
  DELETE FROM rb_model.vector_artifacts a USING jsonb_array_elements(q.plan->'artifacts') x
   WHERE a.deployment_id=p_deployment AND a.embedding_fingerprint=x->>0 AND a.input_hash=x->>1
   AND NOT EXISTS(SELECT 1 FROM rb_model.projections p WHERE p.deployment_id=a.deployment_id
     AND p.embedding_fingerprint=a.embedding_fingerprint AND p.input_hash=a.input_hash)
   AND NOT EXISTS(SELECT 1 FROM rb_model.chunks c JOIN rb_model.processing_generations g ON g.deployment_id=c.deployment_id AND g.id=c.generation_id
     WHERE c.deployment_id=a.deployment_id AND c.content_hash=a.input_hash AND g.embedding_fingerprint=a.embedding_fingerprint);
  GET DIAGNOSTICS n = ROW_COUNT;
  SELECT count(*) INTO m FROM rb_model.vector_artifacts a, jsonb_array_elements(q.plan->'artifacts') x
   WHERE a.deployment_id=p_deployment AND a.embedding_fingerprint=x->>0 AND a.input_hash=x->>1;
  v_detail := jsonb_build_object('retained_shared', m);
 ELSIF p_step='notes' THEN
  DELETE FROM rb_notes.links WHERE deployment_id=p_deployment AND from_ref=q.ref;
  GET DIAGNOSTICS n = ROW_COUNT;
  UPDATE rb_notes.notes SET note_type=NULL, owner_account=NULL, captured_by=NULL, authority=NULL, project_id=NULL,
   task_id=NULL, created_at=NULL, updated_at=NULL
   WHERE deployment_id=p_deployment AND ref=q.ref AND note_type IS NOT NULL;
  GET DIAGNOSTICS m = ROW_COUNT;
  v_detail := jsonb_build_object('notes_redacted', m);
 ELSIF p_step='documents' THEN
  DELETE FROM rb_documents.large_media_chunks WHERE deployment_id=p_deployment AND manifest_ref=q.ref;
  GET DIAGNOSTICS m = ROW_COUNT;
  UPDATE rb_documents.documents
   SET original_filename=NULL, probe_verdicts=NULL, page_count=NULL, enriched_by=NULL,
       digest_class=NULL, stored_only_reason=NULL, transcript_ref=NULL, embedding_profile=NULL,
       erased=true
   WHERE deployment_id=p_deployment AND ref=q.ref AND NOT erased;
  GET DIAGNOSTICS n = ROW_COUNT;
  v_detail := jsonb_build_object('documents_redacted', n, 'large_media_chunks_deleted', m);
 ELSIF p_step='revisions' THEN
  DELETE FROM rb_content.revisions WHERE deployment_id=p_deployment
   AND (ref=q.ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND ref IN (q.ref || '.text', q.ref || '.transcript')));
  GET DIAGNOSTICS n = ROW_COUNT;
 ELSIF p_step='objects' THEN
  DELETE FROM rb_content.objects o WHERE q.plan->'digests' ? o.digest AND NOT rb_erasure.digest_referenced(p_deployment, q.ref, o.digest);
  GET DIAGNOSTICS n = ROW_COUNT;
  SELECT count(*) INTO m FROM rb_content.objects o WHERE q.plan->'digests' ? o.digest;
  v_detail := jsonb_build_object('retained_shared', m);
 ELSIF p_step='head' THEN
  UPDATE rb_publication.heads SET tombstoned=true, title='',
    category=CASE WHEN starts_with(ref,'note/') OR starts_with(category,'relaybrain:note-') THEN 'relaybrain:note-erased' ELSE category END,
    publication_version=publication_version+1
   WHERE deployment_id=p_deployment AND ref=q.ref AND tombstoned
   AND (title<>'' OR (
    (starts_with(ref,'note/') OR starts_with(category,'relaybrain:note-')) AND category<>'relaybrain:note-erased'));
  GET DIAGNOSTICS n = ROW_COUNT;
  IF q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' THEN
   UPDATE rb_publication.heads SET tombstoned=true, title='', publication_version=publication_version+1
    WHERE deployment_id=p_deployment AND ref IN (q.ref || '.text', q.ref || '.transcript')
     AND (NOT tombstoned OR title<>'');
  END IF;
  v_detail := jsonb_build_object('filenodes', rb_erasure.filenodes());
 END IF;
 PERFORM set_config('rb_erasure.request', '', true);
 INSERT INTO rb_erasure.steps(deployment_id, request_id, step, affected, detail)
  VALUES (p_deployment, p_request, p_step, n, v_detail || jsonb_build_object('xid', pg_current_xact_id()::text));
 RETURN n;
END $f$;

CREATE OR REPLACE FUNCTION rb_erasure.insert_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE v_ref text;
BEGIN
 IF TG_TABLE_NAME IN ('lexical_chunks','chunks','projections') THEN
  SELECT r.ref INTO v_ref FROM rb_content.revisions r WHERE r.deployment_id=NEW.deployment_id AND r.id=NEW.revision_id;
  v_ref := CASE WHEN v_ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.(text|transcript)$' THEN substring(v_ref from 1 for 36) ELSE v_ref END;
 ELSIF TG_TABLE_NAME='links' THEN
  v_ref := NEW.from_ref;
 ELSE
  v_ref := CASE WHEN NEW.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.(text|transcript)$' THEN substring(NEW.ref from 1 for 36) ELSE NEW.ref END;
 END IF;
 PERFORM 1 FROM rb_publication.heads h WHERE h.deployment_id=NEW.deployment_id AND h.ref=v_ref FOR KEY SHARE;
 IF EXISTS(SELECT 1 FROM rb_erasure.requests q
   WHERE q.deployment_id=NEW.deployment_id AND q.ref=v_ref AND q.closed_at IS NULL) THEN
  RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
 END IF;
 RETURN NEW;
END $f$;

CREATE OR REPLACE FUNCTION rb_erasure.head_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q_id uuid; v_ref text;
BEGIN
 v_ref := CASE WHEN OLD.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.(text|transcript)$' THEN substring(OLD.ref from 1 for 36) ELSE OLD.ref END;
 SELECT q.id INTO q_id FROM rb_erasure.requests q WHERE q.deployment_id=OLD.deployment_id AND q.ref=v_ref AND q.closed_at IS NULL;
 IF NOT FOUND THEN RETURN NEW; END IF;
 IF rb_erasure.current_request(OLD.deployment_id) IS DISTINCT FROM q_id OR NOT NEW.tombstoned OR NEW.title<>''
   OR ROW(NEW.compartment_id,NEW.content_sha256,NEW.byte_length,NEW.kind)
      IS DISTINCT FROM ROW(OLD.compartment_id,OLD.content_sha256,OLD.byte_length,OLD.kind)
   OR (NEW.category IS DISTINCT FROM OLD.category AND NOT ((starts_with(OLD.ref,'note/') OR starts_with(OLD.category,'relaybrain:note-'))
      AND NEW.category='relaybrain:note-erased')) THEN
  RAISE EXCEPTION 'an erasure is open for this reference' USING ERRCODE='55006';
 END IF;
 RETURN NEW;
END $f$;

CREATE OR REPLACE FUNCTION rb_erasure.close(p_deployment uuid, p_request uuid, p_policy jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE q rb_erasure.requests; v_days integer; v_archive integer; left_over text; v_receipt jsonb; counts jsonb; retained jsonb; now_ts timestamptz;
BEGIN
 SELECT * INTO q FROM rb_erasure.requests WHERE deployment_id=p_deployment AND id=p_request FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'unknown erasure request' USING ERRCODE='22023'; END IF;
 IF q.closed_at IS NOT NULL THEN RETURN q.receipt; END IF;
 IF jsonb_typeof(p_policy) IS DISTINCT FROM 'object' OR jsonb_typeof(p_policy->'backup_retention_days') IS DISTINCT FROM 'number'
   OR (p_policy ? 'wal_archive_retention_days' AND jsonb_typeof(p_policy->'wal_archive_retention_days') NOT IN ('number','null'))
   OR (SELECT count(*) FROM jsonb_object_keys(p_policy) k WHERE k NOT IN ('backup_retention_days','wal_archive_retention_days'))>0 THEN
  RAISE EXCEPTION 'erasure policy shape' USING ERRCODE='22023';
 END IF;
 v_days := (p_policy->>'backup_retention_days')::integer;
 v_archive := (p_policy->>'wal_archive_retention_days')::integer;
 IF v_days NOT BETWEEN 0 AND 3650 OR (v_archive IS NOT NULL AND v_archive NOT BETWEEN 0 AND 3650) THEN
  RAISE EXCEPTION 'erasure policy bounds' USING ERRCODE='22023';
 END IF;
 IF EXISTS(SELECT 1 FROM unnest(rb_erasure.step_order()) s WHERE NOT EXISTS(SELECT 1 FROM rb_erasure.steps x
   WHERE x.deployment_id=p_deployment AND x.request_id=p_request AND x.step=s)) THEN
  RAISE EXCEPTION 'erasure close before every step' USING ERRCODE='55000';
 END IF;
 PERFORM rb_erasure.require_plan_complete(p_deployment, q.ref, q.plan);
 left_over := CASE
  WHEN EXISTS(SELECT 1 FROM rb_lexical.entries WHERE deployment_id=p_deployment
    AND (ref=q.ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND ref IN (q.ref || '.text', q.ref || '.transcript')))) THEN 'lexical rows'
  WHEN EXISTS(SELECT 1 FROM rb_notes.links WHERE deployment_id=p_deployment AND from_ref=q.ref) THEN 'note links'
  WHEN EXISTS(SELECT 1 FROM rb_notes.notes WHERE deployment_id=p_deployment AND ref=q.ref AND note_type IS NOT NULL) THEN 'an unredacted note'
  WHEN EXISTS(SELECT 1 FROM rb_documents.large_media_chunks WHERE deployment_id=p_deployment AND manifest_ref=q.ref) THEN 'large media chunks'
  WHEN EXISTS(SELECT 1 FROM rb_documents.documents WHERE deployment_id=p_deployment AND ref=q.ref
    AND (NOT erased OR NOT tombstoned OR original_filename IS NOT NULL OR probe_verdicts IS NOT NULL
     OR page_count IS NOT NULL OR enriched_by IS NOT NULL OR digest_class IS NOT NULL
     OR stored_only_reason IS NOT NULL OR transcript_ref IS NOT NULL OR embedding_profile IS NOT NULL)) THEN 'an unredacted document'
  WHEN EXISTS(SELECT 1 FROM rb_content.revisions WHERE deployment_id=p_deployment
    AND (ref=q.ref OR (q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' AND ref IN (q.ref || '.text', q.ref || '.transcript')))) THEN 'revisions'
  WHEN EXISTS(SELECT 1 FROM rb_model.chunks c, jsonb_array_elements_text(q.plan->'revisions') r
    WHERE c.deployment_id=p_deployment AND c.revision_id=r::uuid) THEN 'chunks'
  WHEN EXISTS(SELECT 1 FROM rb_model.projections p, jsonb_array_elements_text(q.plan->'revisions') r
    WHERE p.deployment_id=p_deployment AND p.revision_id=r::uuid) THEN 'projections'
  WHEN EXISTS(SELECT 1 FROM rb_model.vector_artifacts a, jsonb_array_elements(q.plan->'artifacts') x
    WHERE a.deployment_id=p_deployment AND a.embedding_fingerprint=x->>0 AND a.input_hash=x->>1
    AND NOT EXISTS(SELECT 1 FROM rb_model.projections p WHERE p.deployment_id=a.deployment_id AND p.embedding_fingerprint=a.embedding_fingerprint AND p.input_hash=a.input_hash)
    AND NOT EXISTS(SELECT 1 FROM rb_model.chunks c JOIN rb_model.processing_generations g ON g.deployment_id=c.deployment_id AND g.id=c.generation_id
      WHERE c.deployment_id=a.deployment_id AND c.content_hash=a.input_hash AND g.embedding_fingerprint=a.embedding_fingerprint)) THEN 'unreferenced artifacts'
  WHEN EXISTS(SELECT 1 FROM rb_content.objects o WHERE q.plan->'digests' ? o.digest
    AND NOT rb_erasure.digest_referenced(p_deployment, q.ref, o.digest)) THEN 'unreferenced commitments'
  WHEN NOT EXISTS(SELECT 1 FROM rb_publication.heads WHERE deployment_id=p_deployment AND ref=q.ref AND tombstoned AND title=''
    AND NOT ((starts_with(ref,'note/') OR starts_with(category,'relaybrain:note-')) AND category<>'relaybrain:note-erased')) THEN 'an unredacted head'
  WHEN q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$'
    AND EXISTS(SELECT 1 FROM rb_publication.heads WHERE deployment_id=p_deployment AND ref IN (q.ref || '.text', q.ref || '.transcript') AND (NOT tombstoned OR title<>'')) THEN 'an unredacted derived head'
  END;
 IF left_over IS NOT NULL THEN RAISE EXCEPTION 'erasure close refused: % remain', left_over USING ERRCODE='55000'; END IF;
 SELECT jsonb_object_agg(step, affected), jsonb_object_agg(step, detail->'retained_shared') FILTER (WHERE detail ? 'retained_shared')
  INTO counts, retained FROM rb_erasure.steps WHERE deployment_id=p_deployment AND request_id=p_request;
 now_ts := clock_timestamp();
 v_receipt := jsonb_build_object(
  'version', 1, 'deployment', p_deployment, 'request', p_request, 'ref', q.ref, 'tombstone_version', q.tombstone_version,
  'opened_at', q.opened_at, 'opened_by', q.opened_by, 'closed_at', now_ts,
  'erased', counts, 'retained_shared', coalesce(retained, '{}'::jsonb),
  'commitments', q.plan->'digests',
  'compaction', (SELECT jsonb_build_object('lsn', detail->>'lsn', 'at', done_at, 'horizon', detail->'horizon',
     'statistics_xid', detail->>'statistics_xid') FROM rb_erasure.steps
     WHERE deployment_id=p_deployment AND request_id=p_request AND step='compact'),
  'wal', jsonb_build_object('close_lsn', pg_current_wal_lsn()::text, 'checkpoint_timeout', current_setting('checkpoint_timeout'),
     'max_wal_size', current_setting('max_wal_size'), 'wal_keep_size', current_setting('wal_keep_size'),
     'archive_mode', current_setting('archive_mode'), 'archive_retention_days', v_archive,
     'archive_deadline', CASE WHEN v_archive IS NULL THEN NULL ELSE now_ts + make_interval(days => v_archive) END),
  'backups', jsonb_build_object('retention_days', v_days, 'deadline', now_ts + make_interval(days => v_days)),
  'residuals', jsonb_build_array(
     'WAL written before close_lsn holds the erased rows until its segments are recycled and overwritten; archived WAL until archive_deadline',
     'backups written before closed_at hold the erased content until the backups deadline; a pg_dump or pg_basebackup started after closed_at excludes it except the planner statistics residual; a file-system or volume copy of the data directory also copies the WAL and freed-block residuals',
     'freed filesystem blocks of the relation files replaced by compaction and of the removed CAS files are not overwritten by RelayBrain',
     'planner statistics: superseded pg_statistic and pg_statistic_ext_data rows can hold sampled values of the erased rows until the database owner or a superuser rewrites those catalogs with VACUUM (FULL) once rb_erasure.horizon reports clear for compaction.statistics_xid, journalled as the request''s statistics step; the live statistics were regenerated from the remaining rows',
     'the access-decision audit (rb_access.decisions) keeps the reference names it recorded: identifiers, not content, append-only by design',
     'a physical standby that connects with hot_standby_feedback during compaction can move the horizon back after the horizon check; a rewrite in that moment can keep erased rows, and record_compaction refuses only while that older horizon still holds'));
 UPDATE rb_erasure.requests SET closed_at=now_ts, receipt=v_receipt WHERE deployment_id=p_deployment AND id=p_request;
 RETURN v_receipt;
END $f$;

REVOKE ALL ON FUNCTION
 rb_documents.large_media_chunks_door(),
 rb_documents.account_lifetime_used_bytes(uuid,text),
 rb_documents.project_used_bytes(uuid,text),
 rb_documents.check_and_record_transcription_seconds(uuid,text,integer,integer),
 rb_documents.check_and_record_external_spend(uuid,text,bigint,bigint),
 rb_documents.record_digestion_metadata(uuid,text,text,text,text,text,text),
 rb_documents.erasure_open(uuid,text),
 rb_documents.admit_derived_head(uuid,text,uuid),
 rb_documents.native_readable_refs(uuid,uuid,text[]),
 rb_documents.orphan_referenced(text),
 rb_documents.record_digestion(uuid,text,text,boolean,text,integer,text,text,text,integer),
 rb_documents.document_door()
FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_notes.head_door(), rb_notes.revision_door() FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rb_erasure FROM PUBLIC;
