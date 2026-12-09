-- Registered migration 0032: Large media up to 256 MiB via <= 4 MiB CAS chunks and canonical
-- manifests (ATT-B8, Attachments & Digestion design section 9 "Sizes"; E1258).
--
-- Role grants live in deployment/target-roles/provision-documents.sql, never here.

DO $guard$
DECLARE
 owner_name text;
 is_super boolean;
BEGIN
 IF to_regclass('rb_documents.large_media_chunks') IS NULL
   OR to_regclass('rb_documents.quota_policies') IS NULL THEN
  RAISE EXCEPTION '0032_large_media requires 0031_erasure_extension_and_quotas'
   USING ERRCODE='55000';
 END IF;
 IF to_regprocedure('rb_documents.large_media_manifest(uuid,text)') IS NOT NULL
   OR EXISTS(
    SELECT 1 FROM pg_catalog.pg_attribute a
    JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
    JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='rb_documents' AND c.relname='documents' AND a.attname='is_large_media' AND NOT a.attisdropped) THEN
  RAISE EXCEPTION '0032_large_media is already applied'
   USING ERRCODE='55000';
 END IF;
 IF EXISTS(SELECT 1 FROM rb_erasure.requests WHERE closed_at IS NULL) THEN
  RAISE EXCEPTION '0032 refused: an erasure request is open; close it before extending document limits'
   USING ERRCODE='55006';
 END IF;
 SELECT r.rolsuper INTO is_super FROM pg_catalog.pg_roles r WHERE r.rolname=current_user;
 FOR owner_name IN
  SELECT t.tableowner FROM pg_catalog.pg_tables t
  WHERE (t.schemaname='rb_documents' AND t.tablename='documents')
     OR (t.schemaname='rb_governor' AND t.tablename='document_proposals')
     OR (t.schemaname='rb_publication' AND t.tablename='heads')
     OR (t.schemaname='rb_erasure' AND t.tablename='requests')
 LOOP
  IF NOT is_super AND owner_name IS DISTINCT FROM current_user THEN
   RAISE EXCEPTION '0032_large_media requires ownership of document, governor, publication, and erasure tables (owned by %)', owner_name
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
  RAISE EXCEPTION '0032_large_media refused: service role carries a forbidden attribute or membership'
   USING ERRCODE='42501';
 END IF;
END
$guard$;

-- 1. Large-media byte ceiling (256 MiB) scoped strictly to relaybrain:large-media / upload_class='large_media'.
-- Normal documents remain strictly <= 16 MiB (16777216 bytes).
ALTER TABLE rb_publication.heads
 DROP CONSTRAINT heads_byte_length_check,
 ADD CONSTRAINT heads_byte_length_check CHECK(
  (category='relaybrain:large-media' AND byte_length BETWEEN 1 AND 268435456)
  OR (category<>'relaybrain:large-media' AND byte_length BETWEEN 0 AND 16777216));

ALTER TABLE rb_documents.documents
 ADD COLUMN is_large_media boolean NOT NULL DEFAULT false,
 ADD COLUMN manifest_sha256 text NULL
  CONSTRAINT documents_manifest_sha256_check CHECK (manifest_sha256 IS NULL OR manifest_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
 ADD COLUMN whole_sha256 text NULL
  CONSTRAINT documents_whole_sha256_check CHECK (whole_sha256 IS NULL OR whole_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
 DROP CONSTRAINT documents_byte_length_check,
 ADD CONSTRAINT documents_byte_length_check CHECK(
  (NOT is_large_media AND byte_length BETWEEN 0 AND 16777216)
  OR (is_large_media AND byte_length BETWEEN 1 AND 268435456)),
 ADD CONSTRAINT documents_large_media_shape CHECK(
  (NOT is_large_media AND manifest_sha256 IS NULL AND whole_sha256 IS NULL)
  OR (is_large_media AND manifest_sha256 IS NOT NULL AND whole_sha256 IS NOT NULL));

ALTER TABLE rb_governor.document_proposals
 ADD COLUMN upload_class text NOT NULL DEFAULT 'document'
  CONSTRAINT document_proposals_upload_class_check CHECK (upload_class IN ('document','large_media')),
 ADD COLUMN manifest_sha256 text NULL
  CONSTRAINT document_proposals_manifest_sha256_check CHECK (manifest_sha256 IS NULL OR manifest_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
 ADD COLUMN manifest_chunks jsonb NULL
  CONSTRAINT document_proposals_manifest_chunks_check CHECK (manifest_chunks IS NULL OR pg_catalog.jsonb_typeof(manifest_chunks)='array'),
 DROP CONSTRAINT document_proposals_byte_length_check,
 ADD CONSTRAINT document_proposals_byte_length_check CHECK(
  (upload_class='document' AND byte_length BETWEEN 0 AND 16777216)
  OR (upload_class='large_media' AND byte_length BETWEEN 1 AND 268435456)),
 ADD CONSTRAINT document_proposals_large_media_shape CHECK(
  (upload_class='document' AND manifest_sha256 IS NULL AND manifest_chunks IS NULL)
  OR (upload_class='large_media' AND (staging_name IS NULL OR (manifest_sha256 IS NOT NULL AND manifest_chunks IS NOT NULL))));

-- 2. Narrow DEFINER helper for reading large-media chunk manifest metadata without direct table grants.
CREATE FUNCTION rb_documents.large_media_manifest(p_deployment uuid, p_ref text)
RETURNS TABLE(
 is_large_media boolean,
 manifest_sha256 text,
 whole_sha256 text,
 chunk_index integer,
 chunk_sha256 text,
 chunk_byte_length integer
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT d.is_large_media, d.manifest_sha256, d.whole_sha256,
        m.chunk_index, m.chunk_sha256, m.byte_length
 FROM rb_documents.documents d
 LEFT JOIN rb_documents.large_media_chunks m
  ON m.deployment_id=d.deployment_id AND m.manifest_ref=d.ref
 WHERE d.deployment_id=p_deployment AND d.ref=p_ref AND d.is_large_media AND NOT d.erased
 ORDER BY m.chunk_index
$f$;

-- 3. Extend orphan_referenced, document_door, head_agreement, head_door, and erasure digest_referenced.
CREATE OR REPLACE FUNCTION rb_documents.orphan_referenced(p_digest text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT EXISTS(SELECT 1 FROM rb_content.objects WHERE digest=p_digest)
  OR EXISTS(SELECT 1 FROM rb_content.revisions WHERE content_sha256=p_digest)
  OR EXISTS(SELECT 1 FROM rb_model.vector_artifacts WHERE vector_blob_hash=p_digest)
  OR EXISTS(
   SELECT 1 FROM rb_documents.documents d
   WHERE NOT d.erased
    AND (d.quarantine_sha256=p_digest OR d.released_sha256=p_digest
         OR d.derived_sha256=p_digest OR d.transcript_sha256=p_digest
         OR d.manifest_sha256=p_digest))
  OR EXISTS(
   SELECT 1 FROM rb_governor.document_proposals p
   WHERE p.state IN ('open','committing')
    AND (p.sha256=p_digest OR p.manifest_sha256=p_digest
         OR (p.manifest_chunks IS NOT NULL
             AND EXISTS(SELECT 1 FROM pg_catalog.jsonb_array_elements(p.manifest_chunks) c WHERE c->>'sha256'=p_digest))))
  OR EXISTS(
   SELECT 1 FROM rb_documents.large_media_chunks m
   WHERE m.chunk_sha256=p_digest)
$f$;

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
    NEW.digest_class,NEW.stored_only_reason,NEW.transcript_ref,NEW.transcript_sha256,NEW.embedding_profile,
    NEW.is_large_media,NEW.manifest_sha256,NEW.whole_sha256)
    IS DISTINCT FROM ROW(
    OLD.deployment_id,OLD.ref,OLD.compartment_id,OLD.owner_account,OLD.captured_by,OLD.authority,
    OLD.project_id,OLD.task_id,OLD.media_type,OLD.byte_length,OLD.page_count,OLD.original_filename,
    OLD.probe_verdicts,OLD.digestion_state,OLD.quarantine_sha256,OLD.quarantine_length,
    OLD.derived_ref,OLD.derived_sha256,OLD.enriched_by,OLD.erased,OLD.created_at,
    OLD.digest_class,OLD.stored_only_reason,OLD.transcript_ref,OLD.transcript_sha256,OLD.embedding_profile,
    OLD.is_large_media,OLD.manifest_sha256,OLD.whole_sha256) THEN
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
            NEW.quarantine_sha256,NEW.quarantine_length,NEW.released_sha256,NEW.derived_sha256,NEW.transcript_sha256,
            NEW.is_large_media,NEW.manifest_sha256,NEW.whole_sha256)
        IS NOT DISTINCT FROM ROW(OLD.deployment_id,OLD.ref,OLD.compartment_id,OLD.tombstoned,OLD.byte_length,
            OLD.quarantine_sha256,OLD.quarantine_length,OLD.released_sha256,OLD.derived_sha256,OLD.transcript_sha256,
            OLD.is_large_media,OLD.manifest_sha256,OLD.whole_sha256) THEN
   RETURN NEW;
  END IF;
  IF current_setting('rb_documents.ingest_door', true)=(OLD.deployment_id::text || '/' || OLD.ref)
    AND NOT OLD.tombstoned AND NOT OLD.erased AND NOT NEW.erased
    AND NOT rb_documents.erasure_open(OLD.deployment_id, OLD.ref)
    AND ROW(NEW.deployment_id,NEW.ref,NEW.compartment_id,NEW.owner_account,NEW.captured_by,NEW.authority,
            NEW.project_id,NEW.task_id,NEW.media_type,NEW.byte_length,NEW.original_filename,NEW.probe_verdicts,
            NEW.released_sha256,NEW.tombstoned,NEW.erased,NEW.created_at,
            NEW.is_large_media,NEW.manifest_sha256,NEW.whole_sha256)
        IS NOT DISTINCT FROM ROW(OLD.deployment_id,OLD.ref,OLD.compartment_id,OLD.owner_account,OLD.captured_by,OLD.authority,
            OLD.project_id,OLD.task_id,OLD.media_type,OLD.byte_length,OLD.original_filename,OLD.probe_verdicts,
            OLD.released_sha256,OLD.tombstoned,OLD.erased,OLD.created_at,
            OLD.is_large_media,OLD.manifest_sha256,OLD.whole_sha256) THEN
   RETURN NEW;
  END IF;
 END IF;
 RAISE EXCEPTION 'documents are written only through the governed door' USING ERRCODE='42501';
END $f$;

CREATE OR REPLACE FUNCTION rb_documents.head_agreement() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE
 h rb_publication.heads;
 d rb_documents.documents;
BEGIN
 SELECT * INTO h FROM rb_publication.heads WHERE deployment_id=NEW.deployment_id AND ref=NEW.ref;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'every document row must have a matching rb_publication.heads row' USING ERRCODE='23514';
 END IF;
 IF h.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}$' AND h.category NOT IN ('relaybrain:document','relaybrain:large-media') THEN
  RETURN NULL;
 END IF;
 SELECT * INTO d FROM rb_documents.documents WHERE deployment_id=NEW.deployment_id AND ref=NEW.ref;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'every document head must have a matching rb_documents.documents row' USING ERRCODE='23514';
 END IF;
 IF d.compartment_id<>h.compartment_id THEN
  RAISE EXCEPTION 'a document row and its head disagree on the compartment' USING ERRCODE='23514';
 END IF;
 IF d.tombstoned<>h.tombstoned THEN
  RAISE EXCEPTION 'a document row and its head disagree on the tombstone' USING ERRCODE='23514';
 END IF;
 IF h.kind<>'docs' OR h.category<>(CASE WHEN d.is_large_media THEN 'relaybrain:large-media' ELSE 'relaybrain:document' END) THEN
  RAISE EXCEPTION 'a document row and its head disagree on the category' USING ERRCODE='23514';
 END IF;
 IF d.is_large_media AND NOT h.tombstoned THEN
  IF h.content_sha256<>d.manifest_sha256 THEN
   RAISE EXCEPTION 'a large media row and its head disagree on the manifest digest' USING ERRCODE='23514';
  END IF;
  IF d.byte_length<>h.byte_length THEN
   RAISE EXCEPTION 'a document row and its head disagree on the byte length' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NULL;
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
 v_doc_orig := NEW.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' OR NEW.category IN ('relaybrain:document','relaybrain:large-media');
 v_doc_text := NEW.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}\.(text|transcript)$'
  OR NEW.category IN ('relaybrain:document-text','relaybrain:document-transcript');
 IF TG_OP='UPDATE' THEN
  v_note := v_note OR starts_with(OLD.ref,'note/') OR starts_with(OLD.category,'relaybrain:note-');
  v_doc_orig := v_doc_orig OR OLD.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' OR OLD.category IN ('relaybrain:document','relaybrain:large-media');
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
   IF NEW.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}$' OR NEW.kind<>'docs' OR NEW.category NOT IN ('relaybrain:document','relaybrain:large-media')
     OR (TG_OP='UPDATE' AND (OLD.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}$' OR OLD.category<>NEW.category OR OLD.category NOT IN ('relaybrain:document','relaybrain:large-media'))) THEN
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
    AND (d.quarantine_sha256=p_digest OR d.released_sha256=p_digest
         OR d.derived_sha256=p_digest OR d.transcript_sha256=p_digest OR d.manifest_sha256=p_digest))
  OR EXISTS(SELECT 1 FROM rb_documents.large_media_chunks m
    WHERE m.deployment_id=p_deployment AND m.manifest_ref<>p_ref AND m.chunk_sha256=p_digest) $f$;

REVOKE ALL ON FUNCTION
 rb_documents.large_media_manifest(uuid,text),
 rb_documents.orphan_referenced(text),
 rb_documents.document_door(),
 rb_documents.head_agreement(),
 rb_notes.head_door(),
 rb_erasure.digest_referenced(uuid,text,text)
FROM PUBLIC;
