-- Model generations, unchanged-vector artifacts and the active-generation pointer (S1 foundation
-- F:21, F:35, F:37, F:43, F:75, F:77, F:112, F:135; contract :19, :48, :55, :57).
-- Role grants are an install/acceptance artefact (contract :48), not DDL: this file, like 0001-0010,
-- contains no privilege statement other than the existing REVOKE ALL ... FROM PUBLIC shape.
-- The chunk half of F:36/F:38/F:39 is NOT here: it keys on revision_id, which has no referent yet.
CREATE SCHEMA rb_model;
REVOKE ALL ON SCHEMA rb_model FROM PUBLIC;
-- F:35 column set exactly, under F:21 deployment scope. provider_config_id is the F:35 edge to the
-- persisted configuration of 0010 (composite because that key is composite); embedding_fingerprint
-- is bound from that persisted row by the adapter, never from the caller alone. Every column but
-- status is write-once ("immutable complete specifications"); status moves only along the edge
-- allowlist in rb_model.status_edge_guard, which generations.STATUS_EDGES mirrors verbatim.
CREATE TABLE rb_model.processing_generations(
 deployment_id uuid NOT NULL,
 id uuid NOT NULL,
 parser_spec text NOT NULL CHECK(length(parser_spec) BETWEEN 1 AND 256),
 chunker_spec text NOT NULL CHECK(length(chunker_spec) BETWEEN 1 AND 256),
 provider_config_id text NOT NULL CHECK(provider_config_id ~ '^[0-9a-f]{64}$'),
 embedding_fingerprint text NOT NULL CHECK(embedding_fingerprint ~ '^[0-9a-f]{64}$'),
 dimensions integer NOT NULL CHECK(dimensions BETWEEN 1 AND 65536),
 metric text NOT NULL CHECK(metric IN ('cosine','dot','euclidean')),
 status text NOT NULL DEFAULT 'building' CHECK(status IN ('building','validating','ready','active','retired','failed')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,id),
 FOREIGN KEY(deployment_id,provider_config_id) REFERENCES rb_provider.configs(deployment_id,config_digest)
);
CREATE FUNCTION rb_model.generation_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'generations are retained, never deleted' USING ERRCODE='23514'; END IF;
 IF ROW(NEW.deployment_id,NEW.id,NEW.parser_spec,NEW.chunker_spec,NEW.provider_config_id,NEW.embedding_fingerprint,NEW.dimensions,NEW.metric,NEW.created_at)
    IS DISTINCT FROM ROW(OLD.deployment_id,OLD.id,OLD.parser_spec,OLD.chunker_spec,OLD.provider_config_id,OLD.embedding_fingerprint,OLD.dimensions,OLD.metric,OLD.created_at) THEN
  RAISE EXCEPTION 'immutable generation specification' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER generation_immutable BEFORE UPDATE OR DELETE ON rb_model.processing_generations
 FOR EACH ROW EXECUTE FUNCTION rb_model.generation_guard();
-- The status edge allowlist. Pointer-bound edges (ready->active, active->retired, retired->active)
-- are emitted only by the activation adapters together with the rb_model.generation_heads write.
CREATE FUNCTION rb_model.status_edge_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN
 IF NEW.status<>OLD.status AND (OLD.status,NEW.status) NOT IN (
   ('building','validating'),('validating','ready'),('ready','active'),('active','retired'),('retired','active'),
   ('building','failed'),('validating','failed'),('ready','failed'),('active','failed'),('retired','failed')) THEN
  RAISE EXCEPTION 'generation status edge not allowed' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER generation_status_edge BEFORE UPDATE ON rb_model.processing_generations
 FOR EACH ROW EXECUTE FUNCTION rb_model.status_edge_guard();
REVOKE ALL ON rb_model.processing_generations FROM PUBLIC;
-- F:37 column set plus deployment_id (F:21). DECLARED DEVIATION: F:37 names
-- PK(embedding_fingerprint,input_hash) with no deployment scope, which would let one deployment
-- reuse a vector produced from another deployment's content; the fail-closed default scopes the key
-- and forbids cross-deployment reuse until an owner ruling widens it. vector_blob_hash is the RBV1
-- checksum committed to rb_content.objects (0009) before this row can exist. Byte-identical
-- artifacts (F:112): no row is ever updated or deleted.
CREATE TABLE rb_model.vector_artifacts(
 deployment_id uuid NOT NULL,
 embedding_fingerprint text NOT NULL CHECK(embedding_fingerprint ~ '^[0-9a-f]{64}$'),
 input_hash text NOT NULL CHECK(input_hash ~ '^[0-9a-f]{64}$'),
 vector_blob_hash text NOT NULL CHECK(vector_blob_hash ~ '^[0-9a-f]{64}$'),
 dimensions integer NOT NULL CHECK(dimensions BETWEEN 1 AND 65536),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,embedding_fingerprint,input_hash),
 FOREIGN KEY(vector_blob_hash) REFERENCES rb_content.objects(digest)
);
CREATE FUNCTION rb_model.immutable_artifact() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN RAISE EXCEPTION 'vector artifacts are immutable' USING ERRCODE='23514'; END $f$;
CREATE TRIGGER artifact_immutable BEFORE UPDATE OR DELETE ON rb_model.vector_artifacts
 FOR EACH ROW EXECUTE FUNCTION rb_model.immutable_artifact();
REVOKE ALL ON rb_model.vector_artifacts FROM PUBLIC;
-- F:43 exactly. DECLARED DEVIATION: named generation_heads because rb_publication.heads (0003) is
-- the per-ref content pointer with a different meaning. One row per deployment: the single-active
-- property is the primary key, not a runtime check. Replacement is one expected-epoch conditional
-- UPDATE; a stale caller matches zero rows and loses.
CREATE TABLE rb_model.generation_heads(
 deployment_id uuid PRIMARY KEY,
 generation_id uuid NOT NULL,
 publication_epoch bigint NOT NULL CHECK(publication_epoch>0),
 FOREIGN KEY(deployment_id,generation_id) REFERENCES rb_model.processing_generations(deployment_id,id)
);
REVOKE ALL ON rb_model.generation_heads FROM PUBLIC;
-- Rollback preparation (contract :57, F:77). F:77 admits rollback only to a retained compatible
-- generation "whose data is reconciled with current tombstones/ACLs"; no tombstone or ACL surface
-- exists at this schema version, so that conjunct CANNOT be verified here. A preparation records
-- the intended target and the caller's reconciliation claim as UNVERIFIED (reconciled=false). The
-- CHECK below makes reconciled=true unrepresentable at 0011: no verifier exists, so nothing may
-- write one, and the pointer change in generations.activate_rollback stays unreachable. Relaxing
-- the CHECK is a later, owner-ruled migration that ships the verifier. Rows are append-only.
CREATE TABLE rb_model.rollback_preparations(
 deployment_id uuid NOT NULL,
 id uuid NOT NULL,
 generation_id uuid NOT NULL,
 from_generation_id uuid NOT NULL,
 expected_epoch bigint NOT NULL CHECK(expected_epoch>0),
 reconciled_through_publication_version bigint NOT NULL CHECK(reconciled_through_publication_version>=0),
 reconciled boolean NOT NULL DEFAULT false,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,id),
 FOREIGN KEY(deployment_id,generation_id) REFERENCES rb_model.processing_generations(deployment_id,id),
 FOREIGN KEY(deployment_id,from_generation_id) REFERENCES rb_model.processing_generations(deployment_id,id),
 CONSTRAINT rollback_preparations_unverified_at_0011 CHECK(reconciled=false)
);
CREATE FUNCTION rb_model.immutable_preparation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
BEGIN RAISE EXCEPTION 'rollback preparations are append only' USING ERRCODE='23514'; END $f$;
CREATE TRIGGER preparation_immutable BEFORE UPDATE OR DELETE ON rb_model.rollback_preparations
 FOR EACH ROW EXECUTE FUNCTION rb_model.immutable_preparation();
REVOKE ALL ON rb_model.rollback_preparations FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA rb_model FROM PUBLIC;
