-- The rollback reconciliation verifier (default store N2b, ratified together with 0014_erasure; design section 6.3,
-- docs/foundation-generations.md "Declared deviations" item 3 and "What is NOT proven", F12). docs/rollback-verifier.md.
-- Role grants are an install artefact, not DDL: like 0001-0014 this file contains no GRANT; the one EXECUTE (the
-- ingest worker's, on rb_model.verify_rollback) is in deployment/target-roles/provision-store-capabilities.sql.
--
-- 0011 recorded a rollback preparation's reconciliation claim as UNVERIFIED and made reconciled=true unrepresentable
-- (CHECK rollback_preparations_unverified_at_0011) until a migration ships the verifier. This one, without editing 0011:
-- 1. journals every verification in rb_model.rollback_verifications (append-only, no TRUNCATE);
-- 2. drops that CHECK BY NAME and puts three guards in its place, so that reconciled=true can be written only by the
--    verifier and a rollback can be activated only in the transaction that verified it:
--    - rollback_preparation_insert_guard: a preparation is always inserted unverified (reconciled=false);
--    - rb_model.immutable_preparation (the 0011 trigger and message, new body): the one UPDATE it admits is reconciled
--      false -> true, every other column unchanged, in a transaction that journalled a verification of that row;
--    - rollback_activation_guard: a generation moves retired -> active (the rollback edge; activation proper is
--      ready -> active) only in a transaction that journalled a verification of a preparation targeting it;
-- 3. adds rb_model.verify_rollback(deployment, preparation), SECURITY DEFINER, the only writer of both. Under row locks
--    on the preparation and on the generation pointer it checks what F:77 and design 6.3 name, in the strictest reading
--    this schema can evaluate (docs/rollback-verifier.md says where the text left a choice):
--    R1 the preparation exists in this deployment;
--    R2 the pointer still names the preparation's from-generation at the preparation's expected epoch;
--    R3 retained: the from-generation is active and the target retired;
--    R4 compatible: equal dimensions and metric;
--    R5 retained: the target's per-generation projection index exists;
--    R6 no erasure request is open in the deployment (the rows of its plan may be half removed);
--    R7 the caller's claim: reconciled_through_publication_version is at or past every head's current version;
--    R8 tombstones: the target holds no chunk and no projection of ANY revision of a tombstoned reference (erase the
--       reference first: 0014 removes the rows of every generation);
--    R9 ACLs: at the current publication state the target and the active generation hold projections of exactly the
--       same current revisions. Readers judge every row through its reference's CURRENT head, Compartment and
--       tombstone (docs/erasure.md section 1), so with equal sets the pointer change alters nothing any current
--       permission admits, and no row published under an earlier permission state becomes admissible.

CREATE TABLE rb_model.rollback_verifications(
 deployment_id uuid NOT NULL,
 preparation_id uuid NOT NULL,
 verified_xid xid8 NOT NULL,
 generation_id uuid NOT NULL,
 from_generation_id uuid NOT NULL,
 publication_epoch bigint NOT NULL CHECK(publication_epoch>0),
 publication_version bigint NOT NULL CHECK(publication_version>=0),
 current_revisions bigint NOT NULL CHECK(current_revisions>=0),
 verified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,preparation_id,verified_xid),
 FOREIGN KEY(deployment_id,preparation_id) REFERENCES rb_model.rollback_preparations(deployment_id,id),
 FOREIGN KEY(deployment_id,generation_id) REFERENCES rb_model.processing_generations(deployment_id,id),
 FOREIGN KEY(deployment_id,from_generation_id) REFERENCES rb_model.processing_generations(deployment_id,id)
);
CREATE INDEX rollback_verifications_by_target ON rb_model.rollback_verifications(deployment_id,generation_id,verified_xid);
CREATE FUNCTION rb_model.immutable_verification() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN RAISE EXCEPTION 'rollback verifications are append only' USING ERRCODE='23514'; END $f$;
CREATE TRIGGER verification_immutable BEFORE UPDATE OR DELETE ON rb_model.rollback_verifications
 FOR EACH ROW EXECUTE FUNCTION rb_model.immutable_verification();
CREATE TRIGGER verification_no_truncate BEFORE TRUNCATE ON rb_model.rollback_verifications
 FOR EACH STATEMENT EXECUTE FUNCTION rb_model.immutable_verification();
REVOKE ALL ON rb_model.rollback_verifications FROM PUBLIC;

-- The 0011 CHECK, relaxed by name. Its place is taken by the insert guard and the update guard below.
ALTER TABLE rb_model.rollback_preparations DROP CONSTRAINT rollback_preparations_unverified_at_0011;

CREATE FUNCTION rb_model.preparation_insert_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.reconciled IS DISTINCT FROM false THEN
  RAISE EXCEPTION 'a rollback preparation is recorded unverified; only rb_model.verify_rollback marks it reconciled' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER rollback_preparation_insert_guard BEFORE INSERT ON rb_model.rollback_preparations
 FOR EACH ROW EXECUTE FUNCTION rb_model.preparation_insert_guard();

-- Same trigger (preparation_immutable, 0011) and message; DELETE and every other UPDATE stay refused.
CREATE OR REPLACE FUNCTION rb_model.immutable_preparation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='UPDATE' AND OLD.reconciled=false AND NEW.reconciled=true
  AND ROW(NEW.deployment_id,NEW.id,NEW.generation_id,NEW.from_generation_id,NEW.expected_epoch,
          NEW.reconciled_through_publication_version,NEW.created_at)
   IS NOT DISTINCT FROM ROW(OLD.deployment_id,OLD.id,OLD.generation_id,OLD.from_generation_id,OLD.expected_epoch,
          OLD.reconciled_through_publication_version,OLD.created_at)
  AND EXISTS(SELECT 1 FROM rb_model.rollback_verifications v WHERE v.deployment_id=OLD.deployment_id
   AND v.preparation_id=OLD.id AND v.verified_xid=pg_current_xact_id()) THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'rollback preparations are append only' USING ERRCODE='23514';
END $f$;

-- Runs as the function owner: the ingest worker moves generation statuses but reads no verification.
CREATE FUNCTION rb_model.rollback_activation_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
BEGIN
 IF OLD.status='retired' AND NEW.status='active' AND NOT EXISTS(SELECT 1 FROM rb_model.rollback_verifications v
   WHERE v.deployment_id=NEW.deployment_id AND v.generation_id=NEW.id AND v.verified_xid=pg_current_xact_id()) THEN
  RAISE EXCEPTION 'a rollback is activated only in the transaction that verified it (rb_model.verify_rollback)' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER rollback_activation_guard BEFORE UPDATE OF status ON rb_model.processing_generations
 FOR EACH ROW EXECUTE FUNCTION rb_model.rollback_activation_guard();

CREATE FUNCTION rb_model.verify_rollback(p_deployment uuid, p_preparation uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE p rb_model.rollback_preparations; hd rb_model.generation_heads; t rb_model.processing_generations;
 f rb_model.processing_generations; v_index text; v_version bigint; v_tombstoned bigint; v_missing bigint;
 v_extra bigint; v_current bigint; v_xid xid8;
BEGIN
 IF p_deployment IS NULL OR p_preparation IS NULL THEN
  RAISE EXCEPTION 'rollback refused: a deployment and a preparation are required' USING ERRCODE='22004';
 END IF;
 -- R1
 SELECT * INTO p FROM rb_model.rollback_preparations WHERE deployment_id=p_deployment AND id=p_preparation FOR UPDATE;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'rollback refused: unknown preparation' USING ERRCODE='23503';
 END IF;
 -- R2
 SELECT * INTO hd FROM rb_model.generation_heads WHERE deployment_id=p_deployment FOR UPDATE;
 IF NOT FOUND OR hd.generation_id<>p.from_generation_id OR hd.publication_epoch<>p.expected_epoch THEN
  RAISE EXCEPTION 'rollback refused: the generation pointer moved since the preparation' USING ERRCODE='23514';
 END IF;
 SELECT * INTO t FROM rb_model.processing_generations WHERE deployment_id=p_deployment AND id=p.generation_id;
 SELECT * INTO f FROM rb_model.processing_generations WHERE deployment_id=p_deployment AND id=p.from_generation_id;
 -- R3
 IF t.status<>'retired' OR f.status<>'active' THEN
  RAISE EXCEPTION 'rollback refused: the target must be retired and the from-generation active' USING ERRCODE='23514';
 END IF;
 -- R4
 IF t.dimensions<>f.dimensions OR t.metric<>f.metric THEN
  RAISE EXCEPTION 'rollback refused: incompatible generation (dimensions or metric differ)' USING ERRCODE='23514';
 END IF;
 -- R5
 v_index:='rb_model.projection_hnsw_'||left(encode(sha256(convert_to(p_deployment::text||'/'||t.id::text,'UTF8')),'hex'),32);
 IF to_regclass(v_index) IS NULL THEN
  RAISE EXCEPTION 'rollback refused: the target generation''s projection index is missing' USING ERRCODE='23514';
 END IF;
 -- R6
 IF EXISTS(SELECT 1 FROM rb_erasure.requests r WHERE r.deployment_id=p_deployment AND r.closed_at IS NULL) THEN
  RAISE EXCEPTION 'rollback refused: an erasure is open in this deployment' USING ERRCODE='55006';
 END IF;
 -- R7
 SELECT coalesce(max(h.publication_version),0) INTO v_version FROM rb_publication.heads h WHERE h.deployment_id=p_deployment;
 IF v_version>p.reconciled_through_publication_version THEN
  RAISE EXCEPTION 'rollback refused: publication version % is past the reconciled version %', v_version,
   p.reconciled_through_publication_version USING ERRCODE='23514';
 END IF;
 -- R8
 SELECT count(*) INTO v_tombstoned FROM rb_publication.heads h
  JOIN rb_content.revisions r ON r.deployment_id=h.deployment_id AND r.ref=h.ref
  WHERE h.deployment_id=p_deployment AND h.tombstoned
   AND (EXISTS(SELECT 1 FROM rb_model.projections x WHERE x.deployment_id=r.deployment_id AND x.generation_id=t.id AND x.revision_id=r.id)
     OR EXISTS(SELECT 1 FROM rb_model.chunks x WHERE x.deployment_id=r.deployment_id AND x.generation_id=t.id AND x.revision_id=r.id));
 IF v_tombstoned>0 THEN
  RAISE EXCEPTION 'rollback refused: the target holds rows of % revision(s) of tombstoned references; erase them first', v_tombstoned
   USING ERRCODE='23514';
 END IF;
 -- R9
 WITH current_revisions AS (
  SELECT r.id FROM rb_publication.heads h JOIN rb_content.revisions r ON r.deployment_id=h.deployment_id AND r.ref=h.ref
   AND r.publication_version=h.publication_version AND r.content_sha256=h.content_sha256
  WHERE h.deployment_id=p_deployment),
 held AS (
  SELECT EXISTS(SELECT 1 FROM rb_model.projections x WHERE x.deployment_id=p_deployment AND x.generation_id=t.id AND x.revision_id=c.id) AS in_target,
   EXISTS(SELECT 1 FROM rb_model.projections x WHERE x.deployment_id=p_deployment AND x.generation_id=f.id AND x.revision_id=c.id) AS in_active
  FROM current_revisions c)
 SELECT count(*) FILTER (WHERE in_active AND NOT in_target), count(*) FILTER (WHERE in_target AND NOT in_active),
  count(*) FILTER (WHERE in_active) INTO v_missing, v_extra, v_current FROM held;
 IF v_missing>0 THEN
  RAISE EXCEPTION 'rollback refused: the target lacks projections of % current revision(s) the active generation holds', v_missing
   USING ERRCODE='23514';
 END IF;
 IF v_extra>0 THEN
  RAISE EXCEPTION 'rollback refused: the target holds projections of % current revision(s) the active generation does not', v_extra
   USING ERRCODE='23514';
 END IF;
 v_xid:=pg_current_xact_id();
 INSERT INTO rb_model.rollback_verifications(deployment_id,preparation_id,verified_xid,generation_id,from_generation_id,
  publication_epoch,publication_version,current_revisions)
  VALUES(p_deployment,p_preparation,v_xid,t.id,f.id,hd.publication_epoch,v_version,v_current) ON CONFLICT DO NOTHING;
 IF NOT p.reconciled THEN
  UPDATE rb_model.rollback_preparations SET reconciled=true WHERE deployment_id=p_deployment AND id=p_preparation;
 END IF;
 RETURN jsonb_build_object('preparation',p_preparation,'generation',t.id,'from_generation',f.id,
  'publication_epoch',hd.publication_epoch,'publication_version',v_version,'current_revisions',v_current,'xid',v_xid::text);
END $f$;
REVOKE ALL ON FUNCTION rb_model.immutable_verification(),rb_model.preparation_insert_guard(),rb_model.immutable_preparation(),
 rb_model.rollback_activation_guard(),rb_model.verify_rollback(uuid,uuid) FROM PUBLIC;
