-- Vector projections of a generation's chunks (default store N2; design section 5 [C1]; F:38 projections).
-- Role grants are an install/acceptance artefact (contract :48), not DDL: like 0001-0012, this file contains
-- no privilege statement other than REVOKE ... FROM PUBLIC (grants: deployment/target-roles/provision-store.sql).
--
-- PREREQUISITE: pgvector >= 0.8.0 installed as the extension `vector` in schema public by a superuser
-- (deployment/target-roles/provision-vector.sql). pgvector is not a trusted extension, so the migration owner
-- cannot create it; this migration refuses, naming that file, when the extension is absent, elsewhere or older.
DO $prerequisite$
DECLARE v text;
BEGIN
 SELECT e.extversion INTO v FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace
  WHERE e.extname='vector' AND n.nspname='public';
 IF v IS NULL THEN
  RAISE EXCEPTION '0013_projections requires the vector extension in schema public (deployment/target-roles/provision-vector.sql)'
   USING ERRCODE='55000';
 END IF;
 IF pg_catalog.string_to_array(pg_catalog.split_part(v,'-',1),'.')::integer[] < ARRAY[0,8,0] THEN
  RAISE EXCEPTION '0013_projections requires pgvector 0.8.0 or later (iterative index scans), found %', v USING ERRCODE='55000';
 END IF;
END $prerequisite$;

-- One row per chunk of one generation: the vector of that chunk's RBV1 artifact, as a rebuildable projection
-- (design section 5: "The index is a rebuildable projection of the RBV1 artifact"). The column is untyped
-- `vector` so that every generation keeps its own dimensions in the same table; the generation record is the
-- authority for them (checked by projection_guard), and each generation gets its own partial HNSW index over
-- `embedding::vector(<dims>)` (or halfvec above 2,000 dimensions) through rb_model.ensure_projection_index.
-- Those per-generation indexes are runtime objects named projection_hnsw_<32 hex>; the structural schema
-- snapshot leaves them out (schema_snapshot.py), like the rows they index.
-- Immutable once written (UPDATE refused); no login holds DELETE: erasure is N2b's journalled path.
CREATE TABLE rb_model.projections(
 deployment_id uuid NOT NULL,
 generation_id uuid NOT NULL,
 revision_id uuid NOT NULL,
 ordinal integer NOT NULL CHECK(ordinal>=0),
 embedding_fingerprint text NOT NULL CHECK(embedding_fingerprint ~ '^[0-9a-f]{64}$'),
 input_hash text NOT NULL CHECK(input_hash ~ '^[0-9a-f]{64}$'),
 embedding public.vector NOT NULL CHECK(public.vector_dims(embedding) BETWEEN 1 AND 4000),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(deployment_id,generation_id,revision_id,ordinal),
 FOREIGN KEY(deployment_id,revision_id,generation_id,ordinal) REFERENCES rb_model.chunks(deployment_id,revision_id,generation_id,ordinal),
 FOREIGN KEY(deployment_id,embedding_fingerprint,input_hash) REFERENCES rb_model.vector_artifacts(deployment_id,embedding_fingerprint,input_hash)
);
-- The generation is the authority for fingerprint and dimensions, and a projection embeds its own chunk
-- (chunks.reuse_inputs: a chunk's content_hash is the artifact's input_hash). Runs as the inserting role.
CREATE FUNCTION rb_model.projection_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $f$
DECLARE g record; chunk_hash text;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'projections are immutable' USING ERRCODE='23514'; END IF;
 SELECT dimensions, embedding_fingerprint INTO g FROM rb_model.processing_generations
  WHERE deployment_id=NEW.deployment_id AND id=NEW.generation_id;
 IF NOT FOUND OR g.embedding_fingerprint<>NEW.embedding_fingerprint THEN
  RAISE EXCEPTION 'projection fingerprint differs from its generation' USING ERRCODE='23514';
 END IF;
 IF public.vector_dims(NEW.embedding)<>g.dimensions THEN
  RAISE EXCEPTION 'projection dimensions differ from its generation' USING ERRCODE='23514';
 END IF;
 SELECT content_hash INTO chunk_hash FROM rb_model.chunks
  WHERE deployment_id=NEW.deployment_id AND revision_id=NEW.revision_id AND generation_id=NEW.generation_id AND ordinal=NEW.ordinal;
 IF chunk_hash IS DISTINCT FROM NEW.input_hash THEN
  RAISE EXCEPTION 'projection input differs from its chunk' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $f$;
CREATE TRIGGER projection_guard BEFORE INSERT OR UPDATE ON rb_model.projections
 FOR EACH ROW EXECUTE FUNCTION rb_model.projection_guard();
REVOKE ALL ON rb_model.projections FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_model.projection_guard() FROM PUBLIC;

-- The authorized set is read by Compartment: without this index the count and the exact path of the vector
-- driver read every head of the deployment. An index only; no constraint or trigger on heads.
CREATE INDEX heads_by_compartment ON rb_publication.heads(deployment_id,compartment_id);

-- The one per-generation partial HNSW index, derived from the generation record and nothing else: name from
-- (deployment, generation), type vector(<dims>) up to 2,000 dimensions and halfvec(<dims>) up to 4,000, the
-- operator class from the generation's metric. Idempotent; the created index is checked structurally before
-- the name is returned. A plain (not CONCURRENTLY) build holds a SHARE lock on rb_model.projections while it
-- scans the table, so it belongs at generation creation, in its own transaction with a timeout sized for it.
CREATE FUNCTION rb_model.ensure_projection_index(p_deployment uuid,p_generation uuid) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE g record; v_type text; v_ops text; v_name text; ok boolean;
BEGIN
 SELECT dimensions, metric INTO g FROM rb_model.processing_generations WHERE deployment_id=p_deployment AND id=p_generation;
 IF NOT FOUND THEN RAISE EXCEPTION 'unknown generation' USING ERRCODE='23503'; END IF;
 IF g.dimensions>4000 THEN RAISE EXCEPTION 'no HNSW projection index above 4000 dimensions' USING ERRCODE='22023'; END IF;
 v_type:=CASE WHEN g.dimensions<=2000 THEN 'vector' ELSE 'halfvec' END;
 v_ops:=v_type||CASE g.metric WHEN 'cosine' THEN '_cosine_ops' WHEN 'dot' THEN '_ip_ops' WHEN 'euclidean' THEN '_l2_ops' END;
 v_name:='projection_hnsw_'||left(encode(sha256(convert_to(p_deployment::text||'/'||p_generation::text,'UTF8')),'hex'),32);
 EXECUTE format('CREATE INDEX IF NOT EXISTS %I ON rb_model.projections USING hnsw ((embedding::public.%s(%s)) public.%s)'
  ' WITH (m=16, ef_construction=64) WHERE deployment_id=%L::uuid AND generation_id=%L::uuid',
  v_name, v_type, g.dimensions, v_ops, p_deployment, p_generation);
 SELECT EXISTS(SELECT 1 FROM pg_index i JOIN pg_class ic ON ic.oid=i.indexrelid JOIN pg_namespace n ON n.oid=ic.relnamespace
   JOIN pg_am am ON am.oid=ic.relam JOIN pg_opclass oc ON oc.oid=i.indclass[0] JOIN pg_namespace ocn ON ocn.oid=oc.opcnamespace
   WHERE n.nspname='rb_model' AND ic.relname=v_name AND i.indrelid='rb_model.projections'::regclass AND am.amname='hnsw'
   AND i.indnatts=1 AND i.indisvalid AND i.indisready AND oc.opcname=v_ops AND ocn.nspname='public'
   AND pg_get_expr(i.indexprs,i.indrelid)=format('(embedding)::public.%s(%s)',v_type,g.dimensions)
   AND pg_get_expr(i.indpred,i.indrelid)=format('((deployment_id = %L::uuid) AND (generation_id = %L::uuid))',p_deployment,p_generation))
  INTO ok;
 IF NOT ok THEN RAISE EXCEPTION 'projection index % differs from its generation', v_name USING ERRCODE='23514'; END IF;
 RETURN v_name;
END $f$;
REVOKE ALL ON FUNCTION rb_model.ensure_projection_index(uuid,uuid) FROM PUBLIC;
