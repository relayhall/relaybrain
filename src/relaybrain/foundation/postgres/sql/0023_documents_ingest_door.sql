-- 0023_documents_ingest_door.sql: narrow SECURITY DEFINER helpers and document_door()
-- clause for post-commit document digestion by relaybrain_ingest (document door section 7, slice DD-4).
-- Zero new tables, zero direct table grants to relaybrain_ingest, and 0022_documents.sql untouched.

DO $pre$
BEGIN
 IF to_regprocedure('rb_documents.record_digestion(uuid,text,text,boolean,text,integer,text,text,text,integer)') IS NOT NULL THEN
  RAISE EXCEPTION '0023_documents_ingest_door already applied' USING ERRCODE='55000';
 END IF;
 IF to_regclass('rb_documents.documents') IS NULL
  OR to_regprocedure('rb_documents.admit_derived_head(uuid,text,uuid)') IS NULL THEN
  RAISE EXCEPTION '0023_documents_ingest_door requires 0022_documents' USING ERRCODE='55000';
 END IF;
 IF EXISTS(SELECT 1 FROM rb_erasure.requests WHERE closed_at IS NULL) THEN
  RAISE EXCEPTION '0023 refused: an erasure request is open; close it before extending document_door'
   USING ERRCODE='55006';
 END IF;
 IF EXISTS(
  SELECT 1 FROM pg_roles
  WHERE rolname IN ('relaybrain_governor','relaybrain_ingest')
   AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR rolinherit))
  OR EXISTS(
   SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member
   WHERE r.rolname IN ('relaybrain_governor','relaybrain_ingest')) THEN
  RAISE EXCEPTION '0023_documents_ingest_door refused: relaybrain_governor or relaybrain_ingest carries a forbidden role attribute or membership'
   USING ERRCODE='42501';
 END IF;
END $pre$;

-- The digestion candidates of a deployment (or the one named by p_ref): live, not erased, not erasing, not paused, and
-- either queued or quarantined with an owner release recorded. Nothing of the original is returned beyond what the
-- worker needs (no original_filename).
CREATE FUNCTION rb_documents.ingest_candidates(p_deployment uuid, p_ref text)
RETURNS TABLE(
 ref text,
 compartment_id uuid,
 content_sha256 text,
 title text,
 byte_length integer,
 media_type text,
 page_count integer,
 digestion_state text,
 review_paused boolean,
 quarantine_sha256 text,
 released_sha256 text
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $f$
 SELECT
  d.ref,
  d.compartment_id,
  h.content_sha256,
  h.title,
  d.byte_length,
  d.media_type,
  d.page_count,
  d.digestion_state,
  d.review_paused,
  d.quarantine_sha256,
  d.released_sha256
 FROM rb_documents.documents d
 JOIN rb_publication.heads h
  ON h.deployment_id=d.deployment_id AND h.ref=d.ref
 WHERE d.deployment_id=p_deployment
  AND (p_ref IS NULL OR d.ref=p_ref)
  AND NOT d.tombstoned
  AND NOT d.erased
  AND NOT h.tombstoned
  AND NOT d.review_paused
  AND NOT rb_documents.erasure_open(d.deployment_id, d.ref)
  AND (
   d.digestion_state='queued'
   OR (d.digestion_state='quarantined' AND d.released_sha256 IS NOT NULL)
  )
 ORDER BY d.created_at, d.ref COLLATE "C"
$f$;

-- Records one digestion outcome. Writes only a document that is a digestion candidate NOW (the same predicate as
-- ingest_candidates; otherwise false and no write), never lifts a review pause (only the governor's owner
-- review-release does, design 7.5), binds a released re-run to released_sha256, and admits a derived head only for a
-- done binary original (design 2.1).
CREATE FUNCTION rb_documents.record_digestion(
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
   IF p_derived_ref IS DISTINCT FROM (p_ref || '.text') OR p_derived_sha256 IS NULL THEN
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
      derived_ref=p_derived_ref,
      derived_sha256=p_derived_sha256,
      enriched_by=p_enriched_by,
      page_count=coalesce(p_page_count, page_count)
  WHERE deployment_id=p_deployment AND ref=p_ref;
 PERFORM set_config('rb_documents.ingest_door', '', true);
 RETURN true;
END $f$;

-- Capability-mode read revalidation (design 9.1; DD-2 review N1): the native login's bound reads (0007 native_head,
-- 0016/0018 search) know nothing of rb_documents, so the source passes every document reference they return through
-- this function. It answers the given references that may be read now: a reference that does not name a document
-- passes; a document original or its derived text passes only while the original is live (row and head), not
-- paused, not erased, and the head read sits in the original's Compartment. Bound to the caller's (deployment, chain)
-- in rb_access.native_logins, as every native capability.
CREATE FUNCTION rb_documents.native_readable_refs(p_deployment uuid, p_chain uuid, p_refs text[])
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
  r.ref COLLATE "C" !~ '^doc/[0-9a-f]{32}(\.text)?$'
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
    NEW.derived_ref,NEW.derived_sha256,NEW.enriched_by,NEW.erased,NEW.created_at)
    IS DISTINCT FROM ROW(
    OLD.deployment_id,OLD.ref,OLD.compartment_id,OLD.owner_account,OLD.captured_by,OLD.authority,
    OLD.project_id,OLD.task_id,OLD.media_type,OLD.byte_length,OLD.page_count,OLD.original_filename,
    OLD.probe_verdicts,OLD.digestion_state,OLD.quarantine_sha256,OLD.quarantine_length,
    OLD.derived_ref,OLD.derived_sha256,OLD.enriched_by,OLD.erased,OLD.created_at) THEN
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
    AND ROW(NEW.deployment_id,NEW.ref,NEW.compartment_id,NEW.tombstoned,NEW.byte_length,
            NEW.quarantine_sha256,NEW.quarantine_length,NEW.released_sha256,NEW.derived_sha256)
        IS NOT DISTINCT FROM ROW(OLD.deployment_id,OLD.ref,OLD.compartment_id,OLD.tombstoned,OLD.byte_length,
            OLD.quarantine_sha256,OLD.quarantine_length,OLD.released_sha256,OLD.derived_sha256) THEN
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

REVOKE ALL ON FUNCTION
 rb_documents.ingest_candidates(uuid,text),
 rb_documents.native_readable_refs(uuid,uuid,text[]),
 rb_documents.record_digestion(uuid,text,text,boolean,text,integer,text,text,text,integer),
 rb_documents.document_door()
FROM PUBLIC;
