-- Registered migration 0037: CodeMap v2 slice CM-2b (RM-2, renumbered from 0030 onto 0036; E952 CQ1-CQ4, E961, E538 R11/R12).
-- 1. Upgrades rb_erasure.{steps, step_order, run_step, deletes_xid} (preserving 0031 .transcript + large_media_chunks)
--    to execute rb_erasure.step_registry dynamically via catalog-verified regprocedure OIDs.
-- 2. Reserves codemap/ head writes on rb_publication.heads for rb_codemap.slice_door / active erasure.
-- 3. Excludes compartment kind 'repository' from rb_governor.write_scope (CM-2a N2).

DO $guard$
BEGIN
 IF to_regprocedure('rb_notes.native_list_clusters_paged(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,text,text,integer,text,text,integer)') IS NULL
    OR to_regclass('rb_publication.door_registry') IS NULL
    OR to_regclass('rb_erasure.step_registry') IS NULL
    OR to_regclass('rb_erasure.table_registry') IS NULL
    OR to_regprocedure('rb_access.codemap_scope(uuid,uuid,text,text[],text,text)') IS NULL
    OR to_regprocedure('rb_erasure.path()') IS NULL
    OR to_regprocedure('rb_governor.write_scope(uuid,text,text[],text,text)') IS NULL THEN
  RAISE EXCEPTION '0037_codemap_erasure_registry needs migrations 0001..0036' USING ERRCODE='55000';
 END IF;
 IF to_regprocedure('rb_publication.codemap_head_reserve()') IS NOT NULL THEN
  RAISE EXCEPTION '0037_codemap_erasure_registry is already applied' USING ERRCODE='55000';
 END IF;
END $guard$;

ALTER TABLE rb_erasure.steps DROP CONSTRAINT steps_step_check;
ALTER TABLE rb_erasure.steps ADD CONSTRAINT steps_step_check
 CHECK(step IN ('lexical','projections','chunks','artifacts','notes','documents','revisions','objects','head','cas','compact','statistics')
       OR step COLLATE "C" ~ '^[a-z][a-z0-9_]{0,62}$');

CREATE OR REPLACE FUNCTION rb_erasure.step_order() RETURNS text[] LANGUAGE sql STABLE SET search_path=pg_catalog AS
$f$ SELECT ARRAY(
  SELECT step_name FROM (
    VALUES
      (100, 'lexical'),
      (200, 'projections'),
      (300, 'chunks'),
      (400, 'artifacts'),
      (500, 'notes'),
      (600, 'documents'),
      (700, 'revisions'),
      (800, 'objects'),
      (900, 'head'),
      (10001, 'cas'),
      (10002, 'compact')
    UNION ALL
    SELECT step_order, step_name FROM rb_erasure.step_registry WHERE active
  ) AS all_steps(ord, step_name)
  ORDER BY ord, step_name COLLATE "C"
) $f$;

CREATE OR REPLACE FUNCTION rb_erasure.deletes_xid(p_deployment uuid, p_request uuid) RETURNS xid8 LANGUAGE sql STABLE SET search_path=pg_catalog AS $f$
 SELECT CASE WHEN count(*) = (SELECT count(*) FROM unnest(rb_erasure.step_order()) x WHERE x NOT IN ('cas','compact'))
             THEN max((s.detail->>'xid')::xid8) END
 FROM rb_erasure.steps s
 WHERE s.deployment_id=p_deployment AND s.request_id=p_request
   AND s.step = ANY(ARRAY(SELECT x FROM unnest(rb_erasure.step_order()) x WHERE x NOT IN ('cas','compact'))) $f$;

CREATE OR REPLACE FUNCTION rb_erasure.run_step(p_deployment uuid, p_request uuid, p_step text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE
 q rb_erasure.requests;
 n bigint := 0;
 m bigint := 0;
 done bigint;
 v_detail jsonb := '{}'::jsonb;
 v_step_fn regprocedure;
 v_schema text;
 v_proname text;
BEGIN
 IF p_step IS NULL THEN
  RAISE EXCEPTION 'not a database erasure step: %', p_step USING ERRCODE='22023';
 END IF;
 IF p_step NOT IN ('lexical','projections','chunks','artifacts','notes','documents','revisions','objects','head') THEN
  SELECT sr.step_function INTO v_step_fn
  FROM rb_erasure.step_registry sr
  WHERE sr.step_name = p_step AND sr.active;
  IF NOT FOUND THEN
   RAISE EXCEPTION 'not a database erasure step: %', p_step USING ERRCODE='22023';
  END IF;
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
    category=CASE WHEN (starts_with(ref,'note/') OR starts_with(category,'relaybrain:note-')) THEN 'relaybrain:note-erased' ELSE category END,
    publication_version=publication_version+1
   WHERE deployment_id=p_deployment AND ref=q.ref AND tombstoned
   AND (title<>'' OR ((starts_with(ref,'note/') OR starts_with(category,'relaybrain:note-')) AND category<>'relaybrain:note-erased'));
  GET DIAGNOSTICS n = ROW_COUNT;
  IF q.ref COLLATE "C" ~ '^doc/[0-9a-f]{32}$' THEN
   UPDATE rb_publication.heads SET tombstoned=true, title='', publication_version=publication_version+1
    WHERE deployment_id=p_deployment AND ref IN (q.ref || '.text', q.ref || '.transcript')
     AND (NOT tombstoned OR title<>'');
  END IF;
  v_detail := jsonb_build_object('filenodes', rb_erasure.filenodes());
 ELSE
  SELECT n.nspname, p.proname INTO v_schema, v_proname
  FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
  WHERE p.oid = v_step_fn;
  IF NOT FOUND THEN
   RAISE EXCEPTION 'registered erasure step function missing: %', p_step USING ERRCODE='55000';
  END IF;
  EXECUTE format('SELECT %I.%I($1, $2)', v_schema, v_proname) INTO n USING p_deployment, q.ref;
  n := coalesce(n, 0);
  v_detail := jsonb_build_object('step_function', v_step_fn::text);
 END IF;
 PERFORM set_config('rb_erasure.request', '', true);
 v_detail := v_detail || jsonb_build_object('xid', pg_current_xact_id()::text);
 INSERT INTO rb_erasure.steps(deployment_id,request_id,step,affected,detail) VALUES(p_deployment,p_request,p_step,n,v_detail);
 RETURN n;
END $f$;
REVOKE ALL ON FUNCTION rb_erasure.run_step(uuid,uuid,text) FROM PUBLIC;

CREATE FUNCTION rb_publication.codemap_head_reserve() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE v_codemap boolean;
BEGIN
 v_codemap := starts_with(NEW.ref, 'codemap/') OR NEW.category = 'relaybrain:codemap-slice';
 IF TG_OP = 'UPDATE' THEN
  v_codemap := v_codemap OR starts_with(OLD.ref, 'codemap/') OR OLD.category = 'relaybrain:codemap-slice';
 END IF;
 IF NOT v_codemap THEN
  RETURN NEW;
 END IF;
 IF rb_erasure.current_request(NEW.deployment_id) IS NOT NULL THEN
  RETURN NEW;
 END IF;
 IF current_setting('rb_codemap.door', true) IS DISTINCT FROM '1' THEN
  RAISE EXCEPTION 'codemap heads are written by the codemap door only' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER codemap_head_reserve BEFORE INSERT OR UPDATE ON rb_publication.heads
 FOR EACH ROW EXECUTE FUNCTION rb_publication.codemap_head_reserve();
REVOKE ALL ON FUNCTION rb_publication.codemap_head_reserve() FROM PUBLIC;

CREATE OR REPLACE FUNCTION rb_governor.write_scope(
 p_deployment uuid, p_subject text, p_groups text[], p_issuer text, p_audience text
) RETURNS TABLE(
 ready boolean, checked_at timestamptz, principal_id text, authority_generation bigint, acl_epoch bigint,
 read_compartments uuid[], write_compartments uuid[], group_ids text[],
 shared_writers_present boolean, shared_writers text[]
) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
BEGIN
 IF p_deployment IS NULL OR p_subject IS NULL OR length(p_subject) NOT BETWEEN 1 AND 256
    OR p_groups IS NULL OR cardinality(p_groups) > 256
    OR EXISTS(SELECT 1 FROM unnest(p_groups) g WHERE g IS NULL OR length(g) > 256)
    OR p_issuer IS NULL OR p_audience IS NULL THEN
  RAISE EXCEPTION 'governor write_scope bounds' USING ERRCODE='23514';
 END IF;
 RETURN QUERY WITH tick AS MATERIALIZED (
  SELECT clock_timestamp() AS checked_at,
         NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off' AS ready
 ), ctx AS (
  SELECT d.*, p.principal_id, p.active AS principal_active, p.mapping_version AS binding_version
  FROM rb_authority.deployments d
  LEFT JOIN rb_authority.principal_bindings p ON p.deployment_id=d.id AND p.assertion_subject=p_subject
  WHERE d.id=p_deployment AND d.issuer=p_issuer AND d.audience=p_audience
 ), eligible AS (
  SELECT ctx.*, tick.checked_at FROM ctx CROSS JOIN tick
  WHERE tick.ready AND NOT ctx.denied AND ctx.authority_generation>0
  AND ctx.principal_active AND ctx.binding_version=ctx.mapping_epoch
  AND tick.checked_at<ctx.authority_expires_at
 ), read_ids AS (
  SELECT DISTINCT c.id
  FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.state='active' AND c.kind<>'repository'
  JOIN rb_authority.compartment_grants g ON g.deployment_id=e.id AND g.compartment_id=c.id AND g.operation='read'
  WHERE (g.subject_type='user' AND g.subject_id=e.principal_id)
  OR (g.subject_type='group' AND EXISTS (
   SELECT 1 FROM rb_authority.group_bindings gb
   WHERE gb.deployment_id=e.id AND gb.active AND gb.group_id=g.subject_id AND gb.assertion_group=ANY(p_groups::text[])
  ))
  UNION
  SELECT c.id
  FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.kind='base' AND c.state='active'
 ), write_ids AS (
  SELECT DISTINCT c.id
  FROM eligible e JOIN rb_authority.compartments c ON c.deployment_id=e.id AND c.state='active' AND c.kind<>'repository'
  JOIN rb_authority.compartment_grants g ON g.deployment_id=e.id AND g.compartment_id=c.id AND g.operation='write'
  WHERE (g.subject_type='user' AND g.subject_id=e.principal_id)
  OR (g.subject_type='group' AND EXISTS (
   SELECT 1 FROM rb_authority.group_bindings gb
   WHERE gb.deployment_id=e.id AND gb.active AND gb.group_id=g.subject_id AND gb.assertion_group=ANY(p_groups::text[])
  ))
 ), grp_ids AS (
  SELECT DISTINCT gb.group_id
  FROM eligible e JOIN rb_authority.group_bindings gb
   ON gb.deployment_id=e.id AND gb.active AND gb.assertion_group=ANY(p_groups::text[])
 )
 SELECT tick.ready, tick.checked_at, e.principal_id, e.authority_generation, e.acl_epoch,
  ARRAY(SELECT id FROM read_ids ORDER BY id) AS read_compartments,
  ARRAY(SELECT id FROM write_ids ORDER BY id) AS write_compartments,
  ARRAY(SELECT group_id FROM grp_ids ORDER BY group_id) AS group_ids,
  (e.id IS NOT NULL AND EXISTS(
   SELECT 1 FROM rb_authority.shared_writer_generations swg
   WHERE swg.deployment_id=e.id AND swg.generation=e.authority_generation
  )) AS shared_writers_present,
  ARRAY(
   SELECT sw.account FROM rb_authority.shared_writers sw
   WHERE e.id IS NOT NULL AND sw.deployment_id=e.id
    AND sw.generation=e.authority_generation AND sw.scope='organisation'
   ORDER BY sw.account
  ) AS shared_writers
 FROM tick LEFT JOIN eligible e ON true;
END $f$;
REVOKE ALL ON FUNCTION rb_governor.write_scope(uuid,text,text[],text,text) FROM PUBLIC;
