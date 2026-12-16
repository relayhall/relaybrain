-- Registered migration 0040: Vector search HNSW index packing & planner stability (Task c9145d64).
--
-- Addresses >8s timeouts in rb_model.search_projections over 1024-dim generations (144,820+ rows):
--   1. rb_model.ensure_projection_index lowers the vector->halfvec index boundary from 2,000 to 768
--      dimensions. A 1024-dim vector HNSW tuple (4,100+ bytes) exceeds half of an 8 KB PostgreSQL page,
--      forcing 1 tuple/page (1,131 MB at 144,820 rows, exceeding 1 GB container RAM); halfvec(1024) packs
--      3 tuples/page (377 MB, 3x smaller) while SELECT still orders admitted hits by full-precision float32.
--   2. rb_model.search_projections resolves v_type dynamically from the live valid/ready projection_hnsw_*
--      index opclass (supporting both legacy vector(<=2000) and new halfvec(>768) indexes across zero-
--      downtime CONCURRENTLY rebuilds) and guards against stale-statistics fallback to projections_pkey +
--      Top-N Sort (enable_sort=off whenever the generation exceeds 10,000 rows, preserving Sort on small
--      generations and maintaining full scope-invariance).
--   3. Refreshes planner statistics on rb_model.projections.

DO $guard$
DECLARE
 is_super boolean;
 epi_owner text;
 sp_owner text;
BEGIN
 IF to_regprocedure('rb_model.ensure_projection_index(uuid,uuid)') IS NULL
    OR to_regprocedure('rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer)') IS NULL THEN
  RAISE EXCEPTION '0040_vector_search_hnsw_stability needs migrations 0013 and 0016' USING ERRCODE='55000';
 END IF;
 IF to_regprocedure('rb_notes.native_list_connectivity(uuid,uuid,uuid[],text[],text[],uuid,text,text,text,text,text,integer)') IS NULL THEN
  RAISE EXCEPTION '0040_vector_search_hnsw_stability needs 0039_notes_connectivity_list' USING ERRCODE='55000';
 END IF;
 SELECT r.rolsuper INTO is_super FROM pg_catalog.pg_roles r WHERE r.rolname=current_user;
 SELECT pg_catalog.pg_get_userbyid(p.proowner) INTO epi_owner
  FROM pg_catalog.pg_proc p WHERE p.oid='rb_model.ensure_projection_index(uuid,uuid)'::regprocedure;
 SELECT pg_catalog.pg_get_userbyid(p.proowner) INTO sp_owner
  FROM pg_catalog.pg_proc p WHERE p.oid='rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer)'::regprocedure;
 IF NOT is_super AND (epi_owner IS DISTINCT FROM current_user OR sp_owner IS DISTINCT FROM current_user) THEN
  RAISE EXCEPTION '0040_vector_search_hnsw_stability requires ownership of rb_model.ensure_projection_index (%) and rb_model.search_projections (%)',
   epi_owner, sp_owner USING ERRCODE='42501';
 END IF;
END
$guard$;

CREATE OR REPLACE FUNCTION rb_model.ensure_projection_index(p_deployment uuid, p_generation uuid) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE g record; v_type text; v_ops text; v_name text; ok boolean;
BEGIN
 SELECT dimensions, metric INTO g FROM rb_model.processing_generations WHERE deployment_id=p_deployment AND id=p_generation;
 IF NOT FOUND THEN RAISE EXCEPTION 'unknown generation' USING ERRCODE='23503'; END IF;
 IF g.dimensions>4000 THEN RAISE EXCEPTION 'no HNSW projection index above 4000 dimensions' USING ERRCODE='22023'; END IF;
 v_type:=CASE WHEN g.dimensions<=768 THEN 'vector' ELSE 'halfvec' END;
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

CREATE OR REPLACE FUNCTION rb_model.search_projections(p_deployment uuid, p_chain uuid, p_generation uuid, p_vector text,
 p_scope uuid[], p_kinds text[], p_categories text[], p_limit integer, p_candidates integer, p_exact_threshold integer,
 p_ef_search integer) RETURNS TABLE(path text, rank integer, ref text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $f$
DECLARE v_head record; v_vector public.vector; v_op text; v_type text; v_index text; v_authorized bigint; v_gen_rows bigint; v_prev_sort text; v_row record; v_rank integer:=0;
BEGIN
 IF p_deployment IS NULL OR p_chain IS NULL OR NOT EXISTS(
  SELECT 1 FROM rb_access.native_logins n WHERE n.login_name=session_user
  AND n.deployment_id=p_deployment AND n.chain_id=p_chain)
 THEN RAISE EXCEPTION 'vector binding' USING ERRCODE='42501'; END IF;
 IF p_generation IS NULL OR p_vector IS NULL OR length(p_vector) NOT BETWEEN 3 AND 262144
 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 25
 OR p_candidates IS NULL OR p_candidates NOT BETWEEN 25 AND 20000
 OR p_exact_threshold IS NULL OR p_exact_threshold NOT BETWEEN 0 AND 100000
 OR p_ef_search IS NULL OR p_ef_search NOT BETWEEN 1 AND 1000
 OR p_scope IS NULL OR cardinality(p_scope) NOT BETWEEN 1 AND 1024 OR array_ndims(p_scope)<>1
 OR p_kinds IS NULL OR cardinality(p_kinds) NOT BETWEEN 1 AND 3 OR array_ndims(p_kinds)<>1
 OR (p_categories IS NOT NULL AND (cardinality(p_categories)>256
   OR (cardinality(p_categories)>0 AND array_ndims(p_categories)<>1)))
 THEN RAISE EXCEPTION 'vector bounds' USING ERRCODE='23514'; END IF;
 IF EXISTS(SELECT 1 FROM unnest(p_scope) x WHERE x IS NULL)
 OR (SELECT count(DISTINCT x) FROM unnest(p_scope) x)<>cardinality(p_scope)
 OR EXISTS(SELECT 1 FROM unnest(p_kinds) x WHERE x IS NULL OR x NOT IN ('code','docs','data'))
 OR (SELECT count(DISTINCT x) FROM unnest(p_kinds) x)<>cardinality(p_kinds)
 OR (p_categories IS NOT NULL AND (
   EXISTS(SELECT 1 FROM unnest(p_categories) x WHERE x IS NULL OR length(x)>128)
   OR (SELECT count(DISTINCT x) FROM unnest(p_categories) x)<>cardinality(p_categories)))
 THEN RAISE EXCEPTION 'vector array shape' USING ERRCODE='23514'; END IF;
 v_vector:=p_vector::public.vector;
 IF public.vector_norm(v_vector)=0 THEN RAISE EXCEPTION 'vector bounds' USING ERRCODE='23514'; END IF;
 SELECT h.generation_id, g.dimensions, g.metric, g.status INTO v_head FROM rb_model.generation_heads h
  JOIN rb_model.processing_generations g ON g.deployment_id=h.deployment_id AND g.id=h.generation_id
  WHERE h.deployment_id=p_deployment;
 IF NOT FOUND THEN RAISE EXCEPTION 'no active vector generation' USING ERRCODE='55000'; END IF;
 IF v_head.generation_id<>p_generation OR v_head.status<>'active' THEN
  RAISE EXCEPTION 'vector generation is not the active generation' USING ERRCODE='55000';
 END IF;
 IF public.vector_dims(v_vector)<>v_head.dimensions THEN
  RAISE EXCEPTION 'vector dimensions differ from the generation' USING ERRCODE='55000';
 END IF;
 v_index:='rb_model.projection_hnsw_'||left(encode(sha256(convert_to(p_deployment::text||'/'||p_generation::text,'UTF8')),'hex'),32);
 v_op:=CASE v_head.metric WHEN 'cosine' THEN '<=>' WHEN 'dot' THEN '<#>' WHEN 'euclidean' THEN '<->' END;
 IF v_op IS NULL OR v_head.dimensions>4000 THEN RAISE EXCEPTION 'vector metric' USING ERRCODE='55000'; END IF;
 SELECT CASE WHEN left(oc.opcname,8)='halfvec_' THEN 'halfvec' WHEN left(oc.opcname,7)='vector_' THEN 'vector' END
  INTO v_type
  FROM pg_index i JOIN pg_opclass oc ON oc.oid=i.indclass[0]
  WHERE i.indexrelid=to_regclass(v_index)::oid AND i.indisvalid AND i.indisready;
 IF v_type IS NULL THEN RAISE EXCEPTION 'vector projection index missing' USING ERRCODE='55000'; END IF;
 PERFORM set_config('plan_cache_mode','force_custom_plan',true), set_config('enable_seqscan','off',true),
  set_config('jit','off',true), set_config('hnsw.ef_search',p_ef_search::text,true),
  set_config('hnsw.iterative_scan','relaxed_order',true),
  set_config('hnsw.max_scan_tuples',greatest(20000,10*p_candidates)::text,true);
 EXECUTE $q$WITH scope AS MATERIALIZED (SELECT c.id FROM rb_authority.compartments c WHERE c.deployment_id=$1 AND c.state='active' AND c.id=ANY($3::uuid[])) SELECT count(*) AS n FROM (SELECT h.ref, p.embedding FROM rb_publication.heads h JOIN rb_content.revisions r ON r.deployment_id=h.deployment_id AND r.ref=h.ref AND r.publication_version=h.publication_version AND r.content_sha256=h.content_sha256 JOIN rb_model.projections p ON p.deployment_id=r.deployment_id AND p.generation_id=$2 AND p.revision_id=r.id WHERE h.deployment_id=$1 AND NOT h.tombstoned AND h.compartment_id IN (SELECT id FROM scope) AND h.kind=ANY($4::text[]) AND ($5::text[] IS NULL OR h.category=ANY($5::text[])) LIMIT $8) authorized$q$
  INTO v_authorized USING p_deployment,p_generation,p_scope,p_kinds,p_categories,p_vector,p_limit,p_exact_threshold+1,p_candidates;
 IF v_authorized=0 THEN
  path:='empty'; rank:=1; ref:=NULL; RETURN NEXT; RETURN;
 END IF;
 IF v_authorized<=p_exact_threshold THEN
  FOR v_row IN EXECUTE format($q$WITH scope AS MATERIALIZED (SELECT c.id FROM rb_authority.compartments c WHERE c.deployment_id=$1 AND c.state='active' AND c.id=ANY($3::uuid[])), authorized AS MATERIALIZED (SELECT h.ref, p.embedding FROM rb_publication.heads h JOIN rb_content.revisions r ON r.deployment_id=h.deployment_id AND r.ref=h.ref AND r.publication_version=h.publication_version AND r.content_sha256=h.content_sha256 JOIN rb_model.projections p ON p.deployment_id=r.deployment_id AND p.generation_id=$2 AND p.revision_id=r.id WHERE h.deployment_id=$1 AND NOT h.tombstoned AND h.compartment_id IN (SELECT id FROM scope) AND h.kind=ANY($4::text[]) AND ($5::text[] IS NULL OR h.category=ANY($5::text[]))) SELECT ref FROM authorized GROUP BY ref ORDER BY min(authorized.embedding::public.vector(%1$s) OPERATOR(public.%2$s) $6::public.vector(%1$s)), ref COLLATE "C" LIMIT $7$q$, v_head.dimensions, v_op, v_type)
   USING p_deployment,p_generation,p_scope,p_kinds,p_categories,p_vector,p_limit,p_exact_threshold+1,p_candidates LOOP
   v_rank:=v_rank+1; path:='exact'; rank:=v_rank; ref:=v_row.ref; RETURN NEXT;
  END LOOP;
 ELSE
  v_prev_sort:=current_setting('enable_sort');
  SELECT count(*) INTO v_gen_rows FROM (SELECT 1 FROM rb_model.projections p WHERE p.deployment_id=p_deployment AND p.generation_id=p_generation LIMIT 10001) q;
  IF v_gen_rows>10000 THEN
   PERFORM set_config('enable_sort','off',true);
  END IF;
  FOR v_row IN EXECUTE format($q$WITH scope AS MATERIALIZED (SELECT c.id FROM rb_authority.compartments c WHERE c.deployment_id=$1 AND c.state='active' AND c.id=ANY($3::uuid[])), candidates AS MATERIALIZED (SELECT p.revision_id, p.embedding::public.vector(%1$s) OPERATOR(public.%2$s) $6::public.vector(%1$s) AS distance FROM rb_model.projections p WHERE p.deployment_id=$1 AND p.generation_id=$2 ORDER BY p.embedding::public.%3$s(%1$s) OPERATOR(public.%2$s) $6::public.%3$s(%1$s) LIMIT $9), judged AS MATERIALIZED (SELECT candidates.distance, r.ref, coalesce(NOT h.tombstoned, false) AS live, coalesce(h.compartment_id IN (SELECT id FROM scope), false) AS in_scope, coalesce(h.kind=ANY($4::text[]), false) AS kind_ok, coalesce($5::text[] IS NULL OR h.category=ANY($5::text[]), false) AS category_ok FROM candidates LEFT JOIN rb_content.revisions r ON r.deployment_id=$1 AND r.id=candidates.revision_id LEFT JOIN rb_publication.heads h ON h.deployment_id=r.deployment_id AND h.ref=r.ref AND h.publication_version=r.publication_version AND h.content_sha256=r.content_sha256), grouped AS MATERIALIZED (SELECT ref, bool_or(live AND in_scope AND kind_ok AND category_ok) AS admitted, min(distance) FILTER (WHERE live AND in_scope AND kind_ok AND category_ok) AS admitted_distance, min(distance) AS any_distance FROM judged GROUP BY ref), ranked AS MATERIALIZED (SELECT ref, admitted, row_number() OVER (ORDER BY admitted DESC, coalesce(admitted_distance, any_distance), ref COLLATE "C") AS rank FROM grouped) SELECT CASE WHEN admitted THEN ref END AS ref FROM ranked WHERE rank <= $7 ORDER BY rank$q$, v_head.dimensions, v_op, v_type)
   USING p_deployment,p_generation,p_scope,p_kinds,p_categories,p_vector,p_limit,p_exact_threshold+1,p_candidates LOOP
   v_rank:=v_rank+1; path:='index'; rank:=v_rank; ref:=v_row.ref; RETURN NEXT;
  END LOOP;
  IF v_gen_rows>10000 THEN
   PERFORM set_config('enable_sort',v_prev_sort,true);
  END IF;
 END IF;
END $f$;

REVOKE ALL ON FUNCTION rb_model.ensure_projection_index(uuid,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION rb_model.search_projections(uuid,uuid,uuid,text,uuid[],text[],text[],integer,integer,integer,integer) FROM PUBLIC;

ANALYZE rb_model.projections;
